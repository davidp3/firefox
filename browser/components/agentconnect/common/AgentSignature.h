/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Shared by the browser and by the agent-poc test program, so this must not
// depend on Gecko.

#ifndef AgentSignature_h
#define AgentSignature_h

#include <stdint.h>
#include <string>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <sys/types.h>
#  include <bsm/audit.h>
#endif

namespace agentconnect {

enum class SignatureStatus {
  // The signature is intact and chains to a trusted root.
  Verified,
  // The signature is intact but its certificate is not trusted.
  Untrusted,
  // No signature, or (on macOS) an ad-hoc signature with no identity.
  Unsigned,
  // A signature is present but does not match the binary.
  Invalid,
  // The check itself failed.
  Error,
};

// All strings are UTF-8.
struct SignatureInfo {
  SignatureStatus status = SignatureStatus::Error;
  std::string detail;
  std::string signerName;
  std::string signerOrganization;
  std::string binaryPath;
  uint32_t pid = 0;
};

#ifdef _WIN32
struct PeerId {
  DWORD pid;
};
#else
struct PeerId {
  pid_t pid;
  audit_token_t auditToken;
};
#endif

// Verifies the code signature of the binary of the process identified by
// aPeer.
SignatureInfo VerifyPeer(const PeerId& aPeer);

inline const char* SignatureStatusName(SignatureStatus aStatus) {
  switch (aStatus) {
    case SignatureStatus::Verified:
      return "verified";
    case SignatureStatus::Untrusted:
      return "untrusted";
    case SignatureStatus::Unsigned:
      return "unsigned";
    case SignatureStatus::Invalid:
      return "invalid";
    case SignatureStatus::Error:
      break;
  }
  return "error";
}

}  // namespace agentconnect

#endif  // AgentSignature_h
