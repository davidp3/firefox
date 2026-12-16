/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "AgentSignature.h"

#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include <stdio.h>
#include <memory>

namespace agentconnect {

namespace {

std::string ToUTF8(const wchar_t* aStr) {
  if (!aStr || !*aStr) {
    return {};
  }
  int len =
      WideCharToMultiByte(CP_UTF8, 0, aStr, -1, nullptr, 0, nullptr, nullptr);
  if (len <= 1) {
    return {};
  }
  std::string result(len - 1, '\0');
  WideCharToMultiByte(CP_UTF8, 0, aStr, -1, &result[0], len, nullptr, nullptr);
  return result;
}

std::string FormatCode(const char* aName, LONG aCode) {
  char buf[64];
  snprintf(buf, sizeof(buf), "%s (0x%08lX)", aName,
           static_cast<unsigned long>(aCode));
  return buf;
}

std::string CertName(PCCERT_CONTEXT aCert, DWORD aType, void* aTypePara) {
  DWORD len = CertGetNameStringW(aCert, aType, 0, aTypePara, nullptr, 0);
  if (len <= 1) {
    return {};
  }
  auto buf = std::make_unique<wchar_t[]>(len);
  CertGetNameStringW(aCert, aType, 0, aTypePara, buf.get(), len);
  return ToUTF8(buf.get());
}

// Reads the signer's certificate out of the embedded Authenticode signature,
// independently of whether the signature is trusted, so that we can still
// show who claims to have signed an untrusted binary.
void ReadSigner(const wchar_t* aPath, SignatureInfo& aInfo) {
  HCERTSTORE store = nullptr;
  HCRYPTMSG msg = nullptr;
  if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, aPath,
                        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                        CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr,
                        nullptr, &store, &msg, nullptr)) {
    return;
  }

  DWORD size = 0;
  if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &size) &&
      size) {
    auto buf = std::make_unique<BYTE[]>(size);
    auto* signer = reinterpret_cast<CMSG_SIGNER_INFO*>(buf.get());
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, signer, &size)) {
      CERT_INFO certInfo = {};
      certInfo.Issuer = signer->Issuer;
      certInfo.SerialNumber = signer->SerialNumber;
      PCCERT_CONTEXT cert = CertFindCertificateInStore(
          store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
          CERT_FIND_SUBJECT_CERT, &certInfo, nullptr);
      if (cert) {
        aInfo.signerName =
            CertName(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, nullptr);
        aInfo.signerOrganization =
            CertName(cert, CERT_NAME_ATTR_TYPE,
                     const_cast<char*>(szOID_ORGANIZATION_NAME));
        CertFreeCertificateContext(cert);
      }
    }
  }

  CryptMsgClose(msg);
  CertCloseStore(store, 0);
}

void CheckTrust(const wchar_t* aPath, SignatureInfo& aInfo) {
  WINTRUST_FILE_INFO fileInfo = {};
  fileInfo.cbStruct = sizeof(fileInfo);
  fileInfo.pcwszFilePath = aPath;

  WINTRUST_DATA data = {};
  data.cbStruct = sizeof(data);
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_NONE;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &fileInfo;
  data.dwStateAction = WTD_STATEACTION_VERIFY;
  data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  LONG result =
      WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
  data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);

  switch (result) {
    case ERROR_SUCCESS:
      aInfo.status = SignatureStatus::Verified;
      break;
    case TRUST_E_NOSIGNATURE:
      aInfo.status = SignatureStatus::Unsigned;
      aInfo.detail = FormatCode("TRUST_E_NOSIGNATURE", result);
      break;
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
      aInfo.status = SignatureStatus::Unsigned;
      aInfo.detail = FormatCode("TRUST_E_SUBJECT_FORM_UNKNOWN", result);
      break;
    case CERT_E_UNTRUSTEDROOT:
      aInfo.status = SignatureStatus::Untrusted;
      aInfo.detail = FormatCode("CERT_E_UNTRUSTEDROOT", result);
      break;
    case CERT_E_UNTRUSTEDTESTROOT:
      aInfo.status = SignatureStatus::Untrusted;
      aInfo.detail = FormatCode("CERT_E_UNTRUSTEDTESTROOT", result);
      break;
    case CERT_E_CHAINING:
      aInfo.status = SignatureStatus::Untrusted;
      aInfo.detail = FormatCode("CERT_E_CHAINING", result);
      break;
    case CERT_E_EXPIRED:
      aInfo.status = SignatureStatus::Untrusted;
      aInfo.detail = FormatCode("CERT_E_EXPIRED", result);
      break;
    case TRUST_E_EXPLICIT_DISTRUST:
      aInfo.status = SignatureStatus::Untrusted;
      aInfo.detail = FormatCode("TRUST_E_EXPLICIT_DISTRUST", result);
      break;
    case TRUST_E_BAD_DIGEST:
      aInfo.status = SignatureStatus::Invalid;
      aInfo.detail = FormatCode("TRUST_E_BAD_DIGEST", result);
      break;
    default:
      aInfo.status = SignatureStatus::Error;
      aInfo.detail = FormatCode("WinVerifyTrust", result);
      break;
  }
}

}  // namespace

SignatureInfo VerifyPeer(const PeerId& aPeer) {
  SignatureInfo info;
  info.pid = aPeer.pid;

  HANDLE process =
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, aPeer.pid);
  if (!process) {
    info.detail = FormatCode("OpenProcess", GetLastError());
    return info;
  }

  wchar_t path[MAX_PATH * 4];
  DWORD pathLen = sizeof(path) / sizeof(path[0]);
  BOOL ok = QueryFullProcessImageNameW(process, 0, path, &pathLen);
  DWORD err = GetLastError();
  CloseHandle(process);
  if (!ok) {
    info.detail = FormatCode("QueryFullProcessImageNameW", err);
    return info;
  }

  info.binaryPath = ToUTF8(path);
  CheckTrust(path, info);
  if (info.status != SignatureStatus::Unsigned) {
    ReadSigner(path, info);
  }
  return info;
}

}  // namespace agentconnect
