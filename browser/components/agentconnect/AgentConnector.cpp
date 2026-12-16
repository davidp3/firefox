/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "AgentConnector.h"

#include <algorithm>

#include "AgentSignature.h"
#include "mozilla/Mutex.h"
#include "mozilla/dom/Promise.h"
#include "nsPrintfCString.h"
#include "nsProxyRelease.h"
#include "nsString.h"
#include "nsThreadUtils.h"
#include "xpcpublic.h"

#ifdef XP_WIN
#  include <windows.h>
#else
#  include <errno.h>
#  include <fcntl.h>
#  include <string.h>
#  include <sys/socket.h>
#  include <sys/un.h>
#  include <unistd.h>
#endif

namespace mozilla {

using agentconnect::PeerId;
using agentconnect::SignatureInfo;

namespace {

#ifdef XP_WIN
using PipeHandle = HANDLE;
const PipeHandle kInvalidPipe = INVALID_HANDLE_VALUE;
#else
using PipeHandle = int;
const PipeHandle kInvalidPipe = -1;
#endif

constexpr size_t kMaxMessageSize = 64 * 1024;

void ClosePipe(PipeHandle aPipe) {
#ifdef XP_WIN
  CloseHandle(aPipe);
#else
  close(aPipe);
#endif
}

// Makes a read in progress on another thread, or about to start, return.
class ReadCanceler {
 public:
#ifdef XP_WIN
  ReadCanceler() : mEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
  ~ReadCanceler() {
    if (mEvent) {
      CloseHandle(mEvent);
    }
  }
  void Cancel(PipeHandle) const { SetEvent(mEvent); }
  HANDLE Event() const { return mEvent; }

 private:
  HANDLE mEvent;
#else
  void Cancel(PipeHandle aPipe) const { shutdown(aPipe, SHUT_RDWR); }
#endif
};

struct ConnectResult {
  nsresult rv = NS_OK;
  nsCString error;
  PipeHandle pipe = kInvalidPipe;
  SignatureInfo signature;
};

ConnectResult ConnectFailure(nsresult aRv, const nsACString& aError) {
  ConnectResult result;
  result.rv = aRv;
  result.error = aError;
  return result;
}

#ifdef XP_WIN

ConnectResult OpenPipe(const nsString& aName) {
  constexpr auto kPrefix = u"\\\\.\\pipe\\"_ns;
  nsAutoString name;
  if (!StringBeginsWith(aName, kPrefix)) {
    name.Assign(kPrefix);
  }
  name.Append(aName);

  const nsDependentSubstring leaf = Substring(name, kPrefix.Length());
  if (leaf.IsEmpty() || leaf.FindChar('\\') != kNotFound ||
      name.Length() > 256) {
    return ConnectFailure(NS_ERROR_INVALID_ARG, "Not a local pipe name"_ns);
  }

  HANDLE pipe = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 2; ++attempt) {
    // SECURITY_IDENTIFICATION keeps the agent from impersonating us.
    pipe = CreateFileW(
        name.get(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr);
    if (pipe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) {
      break;
    }
    WaitNamedPipeW(name.get(), 5000);
  }
  if (pipe == INVALID_HANDLE_VALUE) {
    return ConnectFailure(
        NS_ERROR_CONNECTION_REFUSED,
        nsPrintfCString("CreateFileW failed (%lu)", GetLastError()));
  }

  if (GetFileType(pipe) != FILE_TYPE_PIPE) {
    CloseHandle(pipe);
    return ConnectFailure(NS_ERROR_INVALID_ARG, "Not a pipe"_ns);
  }

  PeerId peer;
  if (!GetNamedPipeServerProcessId(pipe, &peer.pid)) {
    DWORD err = GetLastError();
    CloseHandle(pipe);
    return ConnectFailure(
        NS_ERROR_FAILURE,
        nsPrintfCString("GetNamedPipeServerProcessId failed (%lu)", err));
  }

  ConnectResult result;
  result.pipe = pipe;
  result.signature = agentconnect::VerifyPeer(peer);
  return result;
}

#else

ConnectResult OpenPipe(const nsString& aName) {
  NS_ConvertUTF16toUTF8 path(aName);
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  if (path.IsEmpty() || path[0] != '/' ||
      path.Length() >= sizeof(addr.sun_path) ||
      path.FindChar('\0') != kNotFound) {
    return ConnectFailure(NS_ERROR_INVALID_ARG,
                          "Not an absolute socket path"_ns);
  }
  memcpy(addr.sun_path, path.get(), path.Length());

  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return ConnectFailure(NS_ERROR_FAILURE,
                          nsPrintfCString("socket failed (%d)", errno));
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

  int rv;
  do {
    rv = connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  } while (rv != 0 && errno == EINTR);
  if (rv != 0) {
    int err = errno;
    close(fd);
    return ConnectFailure(NS_ERROR_CONNECTION_REFUSED,
                          nsPrintfCString("connect failed (%d)", err));
  }

  PeerId peer;
  socklen_t len = sizeof(peer.pid);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer.pid, &len) != 0) {
    int err = errno;
    close(fd);
    return ConnectFailure(NS_ERROR_FAILURE,
                          nsPrintfCString("LOCAL_PEERPID failed (%d)", err));
  }
  len = sizeof(peer.auditToken);
  if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &peer.auditToken, &len) != 0) {
    int err = errno;
    close(fd);
    return ConnectFailure(NS_ERROR_FAILURE,
                          nsPrintfCString("LOCAL_PEERTOKEN failed (%d)", err));
  }

  ConnectResult result;
  result.pipe = fd;
  result.signature = agentconnect::VerifyPeer(peer);
  return result;
}

#endif

#ifdef XP_WIN

// Returns false at the end of the stream or on failure, with aRv set.
bool ReadChunk(PipeHandle aPipe, HANDLE aReadEvent, const ReadCanceler& aCancel,
               char* aBuf, DWORD aSize, DWORD* aRead, nsresult* aRv) {
  *aRv = NS_OK;
  OVERLAPPED ov = {};
  ov.hEvent = aReadEvent;
  if (!ReadFile(aPipe, aBuf, aSize, nullptr, &ov)) {
    DWORD err = GetLastError();
    if (err == ERROR_BROKEN_PIPE) {
      return false;
    }
    if (err != ERROR_IO_PENDING) {
      *aRv = NS_ERROR_FAILURE;
      return false;
    }
    HANDLE events[] = {aReadEvent, aCancel.Event()};
    if (WaitForMultipleObjects(2, events, FALSE, INFINITE) != WAIT_OBJECT_0) {
      CancelIoEx(aPipe, &ov);
      GetOverlappedResult(aPipe, &ov, aRead, TRUE);
      *aRv = NS_ERROR_ABORT;
      return false;
    }
  }
  if (!GetOverlappedResult(aPipe, &ov, aRead, FALSE)) {
    if (GetLastError() != ERROR_BROKEN_PIPE) {
      *aRv = NS_ERROR_FAILURE;
    }
    return false;
  }
  return *aRead > 0;
}

#endif

nsresult ReadAll(PipeHandle aPipe, const ReadCanceler& aCancel,
                 nsCString& aOut) {
  char buf[4096];
#ifdef XP_WIN
  HANDLE readEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (!readEvent || !aCancel.Event()) {
    if (readEvent) {
      CloseHandle(readEvent);
    }
    return NS_ERROR_FAILURE;
  }
  nsresult rv = NS_OK;
  DWORD n = 0;
  while (aOut.Length() < kMaxMessageSize &&
         ReadChunk(aPipe, readEvent, aCancel, buf, sizeof(buf), &n, &rv)) {
    aOut.Append(
        buf, std::min(static_cast<size_t>(n), kMaxMessageSize - aOut.Length()));
  }
  CloseHandle(readEvent);
  return rv;
#else
  while (aOut.Length() < kMaxMessageSize) {
    ssize_t n = read(aPipe, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return NS_ERROR_FAILURE;
    }
    if (n == 0) {
      break;
    }
    aOut.Append(
        buf, std::min(static_cast<size_t>(n), kMaxMessageSize - aOut.Length()));
  }
  return NS_OK;
#endif
}

class AgentConnection final : public nsIAgentConnection {
 public:
  NS_DECL_THREADSAFE_ISUPPORTS
  NS_DECL_NSIAGENTCONNECTION

  AgentConnection(PipeHandle aPipe, const SignatureInfo& aSignature)
      : mPipe(aPipe),
        mPid(aSignature.pid),
        mBinaryPath(NS_ConvertUTF8toUTF16(aSignature.binaryPath.c_str())),
        mStatus(agentconnect::SignatureStatusName(aSignature.status)),
        mDetail(NS_ConvertUTF8toUTF16(aSignature.detail.c_str())),
        mSignerName(NS_ConvertUTF8toUTF16(aSignature.signerName.c_str())),
        mSignerOrganization(
            NS_ConvertUTF8toUTF16(aSignature.signerOrganization.c_str())) {}

 private:
  ~AgentConnection() {
    if (mPipe != kInvalidPipe) {
      ClosePipe(mPipe);
    }
  }

  void FinishRead() {
    MutexAutoLock lock(mMutex);
    mReading = false;
    if (mClosed && mPipe != kInvalidPipe) {
      ClosePipe(mPipe);
      mPipe = kInvalidPipe;
    }
  }

  const ReadCanceler mCanceler{};
  Mutex mMutex{"AgentConnection"};
  PipeHandle mPipe MOZ_GUARDED_BY(mMutex);
  bool mReading MOZ_GUARDED_BY(mMutex) = false;
  bool mClosed MOZ_GUARDED_BY(mMutex) = false;

  const uint32_t mPid;
  const nsString mBinaryPath;
  const nsCString mStatus;
  const nsString mDetail;
  const nsString mSignerName;
  const nsString mSignerOrganization;
};

NS_IMPL_ISUPPORTS(AgentConnection, nsIAgentConnection)

NS_IMETHODIMP
AgentConnection::GetPeerProcessId(uint32_t* aPid) {
  *aPid = mPid;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::GetPeerBinaryPath(nsAString& aPath) {
  aPath = mBinaryPath;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::GetSignatureStatus(nsACString& aStatus) {
  aStatus = mStatus;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::GetSignatureDetail(nsAString& aDetail) {
  aDetail = mDetail;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::GetSignerName(nsAString& aName) {
  aName = mSignerName;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::GetSignerOrganization(nsAString& aOrganization) {
  aOrganization = mSignerOrganization;
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::ReadMessage(JSContext* aCx, dom::Promise** aPromise) {
  MOZ_ASSERT(NS_IsMainThread());

  ErrorResult erv;
  RefPtr<dom::Promise> promise =
      dom::Promise::Create(xpc::CurrentNativeGlobal(aCx), erv);
  if (MOZ_UNLIKELY(erv.Failed())) {
    return erv.StealNSResult();
  }

  PipeHandle pipe;
  {
    MutexAutoLock lock(mMutex);
    if (mClosed) {
      return NS_ERROR_NOT_AVAILABLE;
    }
    if (mReading) {
      return NS_ERROR_IN_PROGRESS;
    }
    mReading = true;
    pipe = mPipe;
  }

  auto holder = MakeRefPtr<nsMainThreadPtrHolder<dom::Promise>>(
      "AgentConnection::ReadMessage promise", promise);
  RefPtr<AgentConnection> self = this;
  nsresult rv = NS_DispatchBackgroundTask(
      NS_NewRunnableFunction(
          "AgentConnection::ReadMessage",
          [self, pipe, holder = std::move(holder)]() mutable {
            nsCString message;
            nsresult rv = ReadAll(pipe, self->mCanceler, message);
            self->FinishRead();
            NS_DispatchToMainThread(NS_NewRunnableFunction(
                "AgentConnection::ReadMessage callback",
                [rv, message = std::move(message),
                 holder = std::move(holder)]() {
                  dom::Promise* promise = holder->get();
                  if (NS_SUCCEEDED(rv)) {
                    promise->MaybeResolve(NS_ConvertUTF8toUTF16(message));
                  } else {
                    promise->MaybeRejectWithOperationError(
                        "Reading from the agent failed"_ns);
                  }
                }));
          }),
      NS_DISPATCH_EVENT_MAY_BLOCK);
  if (NS_FAILED(rv)) {
    FinishRead();
    return rv;
  }

  promise.forget(aPromise);
  return NS_OK;
}

NS_IMETHODIMP
AgentConnection::Close() {
  MutexAutoLock lock(mMutex);
  if (mClosed) {
    return NS_OK;
  }
  mClosed = true;
  if (mReading) {
    mCanceler.Cancel(mPipe);
  } else if (mPipe != kInvalidPipe) {
    ClosePipe(mPipe);
    mPipe = kInvalidPipe;
  }
  return NS_OK;
}

}  // namespace

NS_IMPL_ISUPPORTS(AgentConnector, nsIAgentConnector)

NS_IMETHODIMP
AgentConnector::Connect(const nsAString& aPipeName, JSContext* aCx,
                        dom::Promise** aPromise) {
  MOZ_ASSERT(NS_IsMainThread());

  ErrorResult erv;
  RefPtr<dom::Promise> promise =
      dom::Promise::Create(xpc::CurrentNativeGlobal(aCx), erv);
  if (MOZ_UNLIKELY(erv.Failed())) {
    return erv.StealNSResult();
  }

  auto holder = MakeRefPtr<nsMainThreadPtrHolder<dom::Promise>>(
      "AgentConnector::Connect promise", promise);
  nsresult rv = NS_DispatchBackgroundTask(
      NS_NewRunnableFunction(
          "AgentConnector::Connect",
          [name = nsString(aPipeName), holder = std::move(holder)]() mutable {
            ConnectResult result = OpenPipe(name);
            NS_DispatchToMainThread(NS_NewRunnableFunction(
                "AgentConnector::Connect callback",
                [result = std::move(result), holder = std::move(holder)]() {
                  dom::Promise* promise = holder->get();
                  if (NS_FAILED(result.rv)) {
                    promise->MaybeRejectWithOperationError(result.error);
                    return;
                  }
                  nsCOMPtr<nsIAgentConnection> connection =
                      new AgentConnection(result.pipe, result.signature);
                  promise->MaybeResolve(connection);
                }));
          }),
      NS_DISPATCH_EVENT_MAY_BLOCK);
  NS_ENSURE_SUCCESS(rv, rv);

  promise.forget(aPromise);
  return NS_OK;
}

}  // namespace mozilla
