/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "AgentSignature.h"

#include <windows.h>

#include <iterator>

#include "mozilla/Authenticode.h"
#include "mozilla/RefPtr.h"
#include "mozilla/UniquePtr.h"
#include "mozilla/WinDllServices.h"
#include "nsPrintfCString.h"
#include "nsString.h"
#include "nsWindowsHelpers.h"

namespace agentconnect {

namespace {

std::string ToUTF8(const wchar_t* aStr) {
  return std::string(NS_ConvertUTF16toUTF8(aStr).get());
}

// GetBinaryOrgName gives only the certificate's simple display name, which
// for code-signing certificates is normally the organization.
void SetSigner(SignatureInfo& aInfo, const wchar_t* aName) {
  aInfo.signerName = ToUTF8(aName);
  aInfo.signerOrganization = aInfo.signerName;
}

}  // namespace

SignatureInfo VerifyPeer(const PeerId& aPeer) {
  MOZ_ASSERT(!NS_IsMainThread());

  SignatureInfo info;
  info.pid = aPeer.pid;

  nsAutoHandle process(
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, aPeer.pid));
  if (!process) {
    info.detail =
        nsPrintfCString("OpenProcess failed (%lu)", GetLastError()).get();
    return info;
  }

  wchar_t path[MAX_PATH * 4];
  DWORD pathLen = std::size(path);
  if (!QueryFullProcessImageNameW(process.get(), 0, path, &pathLen)) {
    info.detail = nsPrintfCString("QueryFullProcessImageNameW failed (%lu)",
                                  GetLastError())
                      .get();
    return info;
  }
  info.binaryPath = ToUTF8(path);

  RefPtr<mozilla::DllServices> dllSvc = mozilla::DllServices::Get();
  if (!dllSvc) {
    info.detail = "DllServices is unavailable";
    return info;
  }

  if (mozilla::UniquePtr<wchar_t[]> name = dllSvc->GetBinaryOrgName(path)) {
    info.status = SignatureStatus::Verified;
    SetSigner(info, name.get());
    return info;
  }

  if (mozilla::UniquePtr<wchar_t[]> name = dllSvc->GetBinaryOrgName(
          path, nullptr, mozilla::AuthenticodeFlags::SkipTrustVerification)) {
    info.status = SignatureStatus::Untrusted;
    info.detail = "WinVerifyTrust failed";
    SetSigner(info, name.get());
    return info;
  }

  info.status = SignatureStatus::Unsigned;
  info.detail = "no Authenticode signature";
  return info;
}

}  // namespace agentconnect
