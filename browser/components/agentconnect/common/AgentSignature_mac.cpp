/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "AgentSignature.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <stdio.h>
#include <string.h>

namespace agentconnect {

namespace {

template <typename T>
class ScopedCF {
 public:
  ScopedCF() = default;
  explicit ScopedCF(T aRef) : mRef(aRef) {}
  ~ScopedCF() {
    if (mRef) {
      CFRelease(mRef);
    }
  }
  ScopedCF(const ScopedCF&) = delete;
  ScopedCF& operator=(const ScopedCF&) = delete;

  T get() const { return mRef; }
  T* out() { return &mRef; }
  explicit operator bool() const { return !!mRef; }

 private:
  T mRef = nullptr;
};

std::string ToUTF8(CFStringRef aStr) {
  if (!aStr) {
    return {};
  }
  CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength(aStr),
                                                  kCFStringEncodingUTF8) +
                1;
  std::string buf(max, '\0');
  if (!CFStringGetCString(aStr, &buf[0], max, kCFStringEncodingUTF8)) {
    return {};
  }
  buf.resize(strlen(buf.c_str()));
  return buf;
}

std::string FormatStatus(const char* aFunction, OSStatus aStatus) {
  ScopedCF<CFStringRef> message(SecCopyErrorMessageString(aStatus, nullptr));
  char buf[64];
  snprintf(buf, sizeof(buf), " (%d)", static_cast<int>(aStatus));
  std::string result = aFunction;
  if (message) {
    result += ": " + ToUTF8(message.get());
  }
  return result + buf;
}

template <typename T>
T GetTyped(CFDictionaryRef aDict, const void* aKey, CFTypeID aType) {
  if (!aDict) {
    return nullptr;
  }
  CFTypeRef value = CFDictionaryGetValue(aDict, aKey);
  if (!value || CFGetTypeID(value) != aType) {
    return nullptr;
  }
  return static_cast<T>(value);
}

std::string CertOrganization(SecCertificateRef aCert) {
  const void* keys[] = {kSecOIDX509V1SubjectName};
  ScopedCF<CFArrayRef> keyArray(
      CFArrayCreate(nullptr, keys, 1, &kCFTypeArrayCallBacks));
  ScopedCF<CFDictionaryRef> values(
      SecCertificateCopyValues(aCert, keyArray.get(), nullptr));
  auto subject = GetTyped<CFDictionaryRef>(
      values.get(), kSecOIDX509V1SubjectName, CFDictionaryGetTypeID());
  auto fields =
      GetTyped<CFArrayRef>(subject, kSecPropertyKeyValue, CFArrayGetTypeID());
  if (!fields) {
    return {};
  }
  for (CFIndex i = 0; i < CFArrayGetCount(fields); ++i) {
    CFTypeRef field = CFArrayGetValueAtIndex(fields, i);
    if (CFGetTypeID(field) != CFDictionaryGetTypeID()) {
      continue;
    }
    auto dict = static_cast<CFDictionaryRef>(field);
    auto label =
        GetTyped<CFStringRef>(dict, kSecPropertyKeyLabel, CFStringGetTypeID());
    if (label && CFEqual(label, kSecOIDOrganizationName)) {
      return ToUTF8(GetTyped<CFStringRef>(dict, kSecPropertyKeyValue,
                                          CFStringGetTypeID()));
    }
  }
  return {};
}

}  // namespace

SignatureInfo VerifyPeer(const PeerId& aPeer) {
  SignatureInfo info;
  info.pid = static_cast<uint32_t>(aPeer.pid);

  ScopedCF<CFDataRef> token(
      CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(&aPeer.auditToken),
                   sizeof(aPeer.auditToken)));
  const void* attrKeys[] = {kSecGuestAttributeAudit};
  const void* attrValues[] = {token.get()};
  ScopedCF<CFDictionaryRef> attrs(CFDictionaryCreate(
      nullptr, attrKeys, attrValues, 1, &kCFTypeDictionaryKeyCallBacks,
      &kCFTypeDictionaryValueCallBacks));

  ScopedCF<SecCodeRef> code;
  OSStatus status = SecCodeCopyGuestWithAttributes(
      nullptr, attrs.get(), kSecCSDefaultFlags, code.out());
  if (status != errSecSuccess) {
    info.detail = FormatStatus("SecCodeCopyGuestWithAttributes", status);
    return info;
  }

  ScopedCF<SecStaticCodeRef> staticCode;
  status =
      SecCodeCopyStaticCode(code.get(), kSecCSDefaultFlags, staticCode.out());
  if (status != errSecSuccess) {
    info.detail = FormatStatus("SecCodeCopyStaticCode", status);
    return info;
  }

  ScopedCF<CFURLRef> url;
  if (SecCodeCopyPath(staticCode.get(), kSecCSDefaultFlags, url.out()) ==
      errSecSuccess) {
    ScopedCF<CFStringRef> path(
        CFURLCopyFileSystemPath(url.get(), kCFURLPOSIXPathStyle));
    info.binaryPath = ToUTF8(path.get());
  }

  status = SecCodeCheckValidity(code.get(), kSecCSDefaultFlags, nullptr);
  if (status == errSecCSUnsigned) {
    info.status = SignatureStatus::Unsigned;
    info.detail = FormatStatus("SecCodeCheckValidity", status);
    return info;
  }
  bool valid = status == errSecSuccess;
  if (!valid) {
    info.status = SignatureStatus::Invalid;
    info.detail = FormatStatus("SecCodeCheckValidity", status);
  }

  ScopedCF<CFDictionaryRef> signing;
  status = SecCodeCopySigningInformation(
      staticCode.get(), kSecCSSigningInformation, signing.out());
  if (status != errSecSuccess) {
    if (valid) {
      info.detail = FormatStatus("SecCodeCopySigningInformation", status);
    }
    return info;
  }

  auto certs = GetTyped<CFArrayRef>(signing.get(), kSecCodeInfoCertificates,
                                    CFArrayGetTypeID());
  auto teamId = GetTyped<CFStringRef>(signing.get(), kSecCodeInfoTeamIdentifier,
                                      CFStringGetTypeID());

  if (certs && CFArrayGetCount(certs) > 0) {
    auto leaf = static_cast<SecCertificateRef>(
        const_cast<void*>(CFArrayGetValueAtIndex(certs, 0)));
    ScopedCF<CFStringRef> summary(SecCertificateCopySubjectSummary(leaf));
    info.signerName = ToUTF8(summary.get());
    info.signerOrganization = CertOrganization(leaf);
  }
  if (teamId) {
    std::string team = ToUTF8(teamId);
    if (info.signerOrganization.empty()) {
      info.signerOrganization = team;
    } else {
      info.signerOrganization += " (" + team + ")";
    }
  }

  if (!valid) {
    return info;
  }

  if (!certs || CFArrayGetCount(certs) == 0) {
    info.status = SignatureStatus::Unsigned;
    info.detail = "ad-hoc signature with no signing identity";
    return info;
  }

  ScopedCF<SecRequirementRef> requirement;
  status = SecRequirementCreateWithString(
      CFSTR("anchor apple generic"), kSecCSDefaultFlags, requirement.out());
  if (status != errSecSuccess) {
    info.status = SignatureStatus::Error;
    info.detail = FormatStatus("SecRequirementCreateWithString", status);
    return info;
  }

  status =
      SecCodeCheckValidity(code.get(), kSecCSDefaultFlags, requirement.get());
  if (status == errSecSuccess) {
    info.status = SignatureStatus::Verified;
  } else {
    info.status = SignatureStatus::Untrusted;
    info.detail = FormatStatus("anchor apple generic", status);
  }
  return info;
}

}  // namespace agentconnect
