/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// A stand-in for a local agent that wants to talk to the browser. It creates
// a pipe, launches the browser with --agent-connect <pipe>, checks the code
// signature of the process that connects, sends it one message and exits.

#include "AgentSignature.h"

#include <stdio.h>
#include <random>
#include <string>
#include <vector>

#ifdef _WIN32
#  include <windows.h>
#  include <sddl.h>
#  include <shlwapi.h>
#else
#  include <CoreFoundation/CoreFoundation.h>
#  include <CoreServices/CoreServices.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <limits.h>
#  include <signal.h>
#  include <spawn.h>
#  include <stdlib.h>
#  include <string.h>
#  include <sys/socket.h>
#  include <sys/stat.h>
#  include <sys/un.h>
#  include <unistd.h>
extern char** environ;
#endif

using agentconnect::PeerId;
using agentconnect::SignatureInfo;

#ifdef _WIN32
using NativeString = std::wstring;
#  define NATIVE(s) L##s
#else
using NativeString = std::string;
#  define NATIVE(s) s
#endif

namespace {

struct Options {
  NativeString browser;
  std::string message = "Hello, World!";
  std::vector<NativeString> browserArgs;
};

void PrintUsage() {
  printf(
      "Usage: agent-poc [--browser <path>] [--message <text>] [-- <extra "
      "browser arguments>]\n"
      "\n"
      "  --browser <path>  Browser to launch instead of the default browser.\n"
#ifndef _WIN32
      "                    Either an .app bundle or an executable.\n"
#endif
      "  --message <text>  Message to send (default: \"Hello, World!\").\n"
      "  -- ...            Passed to the browser as-is, e.g. -- -P <profile "
      "name>.\n"
      "                    Note that -profile takes a directory, and a "
      "relative one\n"
      "                    is created under the current directory.\n");
}

std::string RandomSuffix() {
  std::random_device rd;
  char buf[32];
  snprintf(buf, sizeof(buf), "%08x%08x", static_cast<unsigned>(rd()),
           static_cast<unsigned>(rd()));
  return buf;
}

void PrintSignature(const SignatureInfo& aInfo) {
  auto orUnknown = [](const std::string& s) {
    return s.empty() ? "(unknown)" : s.c_str();
  };
  printf("Browser signature check:\n");
  printf("  Process:      %u\n", aInfo.pid);
  printf("  Binary:       %s\n", orUnknown(aInfo.binaryPath));
  printf("  Status:       %s%s%s\n",
         agentconnect::SignatureStatusName(aInfo.status),
         aInfo.detail.empty() ? "" : " - ", aInfo.detail.c_str());
  printf("  Signer:       %s\n", orUnknown(aInfo.signerName));
  printf("  Organization: %s\n", orUnknown(aInfo.signerOrganization));
  fflush(stdout);
}

#ifdef _WIN32

std::string ToUTF8(const std::wstring& aStr) {
  if (aStr.empty()) {
    return {};
  }
  int len = WideCharToMultiByte(CP_UTF8, 0, aStr.c_str(), -1, nullptr, 0,
                                nullptr, nullptr);
  std::string result(len, '\0');
  WideCharToMultiByte(CP_UTF8, 0, aStr.c_str(), -1, &result[0], len, nullptr,
                      nullptr);
  result.resize(len - 1);
  return result;
}

void PrintError(const char* aWhat) {
  fprintf(stderr, "error: %s failed (%lu)\n", aWhat, GetLastError());
}

std::wstring DefaultBrowserPath() {
  wchar_t buf[MAX_PATH * 4];
  DWORD len = sizeof(buf) / sizeof(buf[0]);
  if (FAILED(AssocQueryStringW(ASSOCF_IS_PROTOCOL, ASSOCSTR_EXECUTABLE,
                               L"https", L"open", buf, &len))) {
    return {};
  }
  return buf;
}

// Quotes aArg so that CommandLineToArgvW turns it back into the same string.
std::wstring QuoteArg(const std::wstring& aArg) {
  if (!aArg.empty() && aArg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
    return aArg;
  }
  std::wstring result = L"\"";
  for (auto it = aArg.begin();; ++it) {
    size_t backslashes = 0;
    while (it != aArg.end() && *it == L'\\') {
      ++it;
      ++backslashes;
    }
    if (it == aArg.end()) {
      result.append(backslashes * 2, L'\\');
      break;
    }
    if (*it == L'"') {
      result.append(backslashes * 2 + 1, L'\\');
    } else {
      result.append(backslashes, L'\\');
    }
    result.push_back(*it);
  }
  result.push_back(L'"');
  return result;
}

// A DACL granting access to the current user only, so that no other user can
// connect to the pipe before the browser does.
PSECURITY_DESCRIPTOR CreateUserOnlySecurityDescriptor() {
  HANDLE token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return nullptr;
  }
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<BYTE> buf(size);
  BOOL ok = GetTokenInformation(token, TokenUser, buf.data(), size, &size);
  CloseHandle(token);
  if (!ok) {
    return nullptr;
  }

  LPWSTR sid = nullptr;
  if (!ConvertSidToStringSidW(
          reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &sid)) {
    return nullptr;
  }
  std::wstring sddl = std::wstring(L"D:P(A;;GA;;;") + sid + L")";
  LocalFree(sid);

  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
    return nullptr;
  }
  return sd;
}

int Run(const Options& aOptions) {
  std::wstring browser =
      aOptions.browser.empty() ? DefaultBrowserPath() : aOptions.browser;
  if (browser.empty()) {
    fprintf(stderr, "error: could not find the default browser\n");
    return 1;
  }

  std::string suffix = RandomSuffix();
  std::wstring pipeName = L"\\\\.\\pipe\\agent-poc-" +
                          std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::wstring(suffix.begin(), suffix.end());

  PSECURITY_DESCRIPTOR sd = CreateUserOnlySecurityDescriptor();
  if (!sd) {
    PrintError("Creating the pipe's security descriptor");
    return 1;
  }
  SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
  HANDLE pipe = CreateNamedPipeW(
      pipeName.c_str(), PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
      PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0,
      &sa);
  LocalFree(sd);
  if (pipe == INVALID_HANDLE_VALUE) {
    PrintError("CreateNamedPipeW");
    return 1;
  }
  printf("Created pipe %s\n", ToUTF8(pipeName).c_str());

  std::wstring cmdLine =
      QuoteArg(browser) + L" --agent-connect " + QuoteArg(pipeName);
  for (const auto& arg : aOptions.browserArgs) {
    cmdLine += L" " + QuoteArg(arg);
  }
  printf("Launching %s\n", ToUTF8(cmdLine).c_str());
  fflush(stdout);

  STARTUPINFOW si = {sizeof(si)};
  PROCESS_INFORMATION pi = {};
  if (!CreateProcessW(browser.c_str(), &cmdLine[0], nullptr, nullptr, FALSE, 0,
                      nullptr, nullptr, &si, &pi)) {
    PrintError("CreateProcessW");
    CloseHandle(pipe);
    return 1;
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);

  printf("Waiting for the browser to connect (Ctrl+C to give up)...\n");
  fflush(stdout);
  if (!ConnectNamedPipe(pipe, nullptr) &&
      GetLastError() != ERROR_PIPE_CONNECTED) {
    PrintError("ConnectNamedPipe");
    CloseHandle(pipe);
    return 1;
  }

  PeerId peer;
  if (!GetNamedPipeClientProcessId(pipe, &peer.pid)) {
    PrintError("GetNamedPipeClientProcessId");
    CloseHandle(pipe);
    return 1;
  }
  PrintSignature(agentconnect::VerifyPeer(peer));

  DWORD written = 0;
  if (!WriteFile(pipe, aOptions.message.data(),
                 static_cast<DWORD>(aOptions.message.size()), &written,
                 nullptr) ||
      written != aOptions.message.size()) {
    PrintError("WriteFile");
    CloseHandle(pipe);
    return 1;
  }

  printf("Waiting for the user to approve and the browser to read...\n");
  fflush(stdout);
  // Closing the pipe before the browser has read from it would discard the
  // message, so wait until it has.
  if (!FlushFileBuffers(pipe)) {
    fprintf(stderr,
            "error: the browser closed the connection without reading the "
            "message (%lu)\n",
            GetLastError());
    CloseHandle(pipe);
    return 1;
  }
  CloseHandle(pipe);

  printf("Success: sent \"%s\" to the browser and closed the connection.\n",
         aOptions.message.c_str());
  return 0;
}

#else  // macOS

char gSocketPath[sizeof(sockaddr_un::sun_path)];

void RemoveSocketFile() {
  if (gSocketPath[0]) {
    unlink(gSocketPath);
    gSocketPath[0] = '\0';
  }
}

void OnSignal(int aSignal) {
  if (gSocketPath[0]) {
    unlink(gSocketPath);
  }
  _exit(128 + aSignal);
}

void PrintError(const char* aWhat) {
  fprintf(stderr, "error: %s failed (%s)\n", aWhat, strerror(errno));
}

std::string PathFromURL(CFURLRef aURL) {
  char buf[PATH_MAX];
  if (!aURL || !CFURLGetFileSystemRepresentation(
                   aURL, true, reinterpret_cast<UInt8*>(buf), sizeof(buf))) {
    return {};
  }
  return buf;
}

std::string DefaultBrowserPath() {
  CFURLRef url =
      CFURLCreateWithString(nullptr, CFSTR("https://example.com/"), nullptr);
  if (!url) {
    return {};
  }
  CFURLRef app =
      LSCopyDefaultApplicationURLForURL(url, kLSRolesViewer, nullptr);
  CFRelease(url);
  if (!app) {
    return {};
  }
  std::string path = PathFromURL(app);
  CFRelease(app);
  return path;
}

// Running the executable inside the bundle directly, rather than going through
// LaunchServices, lets the browser forward the command line to an instance
// that is already running.
std::string ResolveExecutable(const std::string& aPath) {
  struct stat st;
  if (stat(aPath.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
    return aPath;
  }
  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      nullptr, reinterpret_cast<const UInt8*>(aPath.c_str()), aPath.size(),
      true);
  if (!url) {
    return {};
  }
  std::string exe;
  if (CFBundleRef bundle = CFBundleCreate(nullptr, url)) {
    if (CFURLRef exeURL = CFBundleCopyExecutableURL(bundle)) {
      CFURLRef absolute = CFURLCopyAbsoluteURL(exeURL);
      exe = PathFromURL(absolute);
      if (absolute) {
        CFRelease(absolute);
      }
      CFRelease(exeURL);
    }
    CFRelease(bundle);
  }
  CFRelease(url);
  return exe;
}

bool WriteAll(int aFd, const std::string& aData) {
  size_t offset = 0;
  while (offset < aData.size()) {
    ssize_t n = write(aFd, aData.data() + offset, aData.size() - offset);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    offset += n;
  }
  return true;
}

int Run(const Options& aOptions) {
  std::string browser =
      aOptions.browser.empty() ? DefaultBrowserPath() : aOptions.browser;
  if (browser.empty()) {
    fprintf(stderr, "error: could not find the default browser\n");
    return 1;
  }
  std::string exe = ResolveExecutable(browser);
  if (exe.empty()) {
    fprintf(stderr, "error: could not find the executable in %s\n",
            browser.c_str());
    return 1;
  }

  const char* tmp = getenv("TMPDIR");
  std::string dir = tmp && *tmp ? tmp : "/tmp/";
  if (dir.back() != '/') {
    dir += '/';
  }
  std::string socketPath = dir + "agent-poc-" + std::to_string(getpid()) + "-" +
                           RandomSuffix() + ".sock";
  struct sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  if (socketPath.size() >= sizeof(addr.sun_path)) {
    fprintf(stderr, "error: socket path %s is too long\n", socketPath.c_str());
    return 1;
  }
  memcpy(addr.sun_path, socketPath.c_str(), socketPath.size());

  signal(SIGPIPE, SIG_IGN);
  signal(SIGINT, OnSignal);
  signal(SIGTERM, OnSignal);

  int listener = socket(AF_UNIX, SOCK_STREAM, 0);
  if (listener < 0) {
    PrintError("socket");
    return 1;
  }
  fcntl(listener, F_SETFD, FD_CLOEXEC);

  // Only the current user may connect.
  mode_t oldMask = umask(077);
  int rv =
      bind(listener, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  umask(oldMask);
  if (rv != 0) {
    PrintError("bind");
    close(listener);
    return 1;
  }
  strlcpy(gSocketPath, socketPath.c_str(), sizeof(gSocketPath));

  if (listen(listener, 1) != 0) {
    PrintError("listen");
    RemoveSocketFile();
    close(listener);
    return 1;
  }
  printf("Created socket %s\n", socketPath.c_str());

  std::vector<std::string> args = {exe, "--agent-connect", socketPath};
  args.insert(args.end(), aOptions.browserArgs.begin(),
              aOptions.browserArgs.end());
  std::vector<char*> argv;
  printf("Launching");
  for (auto& arg : args) {
    argv.push_back(&arg[0]);
    printf(" %s", arg.c_str());
  }
  printf("\n");
  fflush(stdout);
  argv.push_back(nullptr);

  pid_t child;
  rv = posix_spawn(&child, exe.c_str(), nullptr, nullptr, argv.data(), environ);
  if (rv != 0) {
    fprintf(stderr, "error: posix_spawn failed (%s)\n", strerror(rv));
    RemoveSocketFile();
    close(listener);
    return 1;
  }

  printf("Waiting for the browser to connect (Ctrl+C to give up)...\n");
  fflush(stdout);
  int conn;
  do {
    conn = accept(listener, nullptr, nullptr);
  } while (conn < 0 && errno == EINTR);
  RemoveSocketFile();
  close(listener);
  if (conn < 0) {
    PrintError("accept");
    return 1;
  }

  PeerId peer;
  socklen_t len = sizeof(peer.pid);
  if (getsockopt(conn, SOL_LOCAL, LOCAL_PEERPID, &peer.pid, &len) != 0) {
    PrintError("getsockopt(LOCAL_PEERPID)");
    close(conn);
    return 1;
  }
  len = sizeof(peer.auditToken);
  if (getsockopt(conn, SOL_LOCAL, LOCAL_PEERTOKEN, &peer.auditToken, &len) !=
      0) {
    PrintError("getsockopt(LOCAL_PEERTOKEN)");
    close(conn);
    return 1;
  }
  PrintSignature(agentconnect::VerifyPeer(peer));

  if (!WriteAll(conn, aOptions.message)) {
    PrintError("write");
    close(conn);
    return 1;
  }
  shutdown(conn, SHUT_WR);

  printf("Waiting for the browser to close the connection...\n");
  fflush(stdout);
  char c;
  for (;;) {
    ssize_t n = read(conn, &c, 1);
    if (n == 0 || (n < 0 && errno != EINTR)) {
      break;
    }
  }
  close(conn);

  printf("Success: sent \"%s\" to the browser and closed the connection.\n",
         aOptions.message.c_str());
  return 0;
}

#endif

}  // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
  SetConsoleOutputCP(CP_UTF8);
#else
int main(int argc, char** argv) {
#endif
  Options options;
  for (int i = 1; i < argc; ++i) {
    NativeString arg = argv[i];
    if (arg == NATIVE("--browser") && i + 1 < argc) {
      options.browser = argv[++i];
    } else if (arg == NATIVE("--message") && i + 1 < argc) {
#ifdef _WIN32
      options.message = ToUTF8(argv[++i]);
#else
      options.message = argv[++i];
#endif
    } else if (arg == NATIVE("--")) {
      options.browserArgs.assign(argv + i + 1, argv + argc);
      break;
    } else if (arg == NATIVE("--help") || arg == NATIVE("-h")) {
      PrintUsage();
      return 0;
    } else {
      PrintUsage();
      return 2;
    }
  }
  return Run(options);
}
