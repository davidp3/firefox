/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_browser_AgentConnector_h
#define mozilla_browser_AgentConnector_h

#include "nsIAgentConnector.h"

namespace mozilla {

class AgentConnector final : public nsIAgentConnector {
 public:
  NS_DECL_ISUPPORTS
  NS_DECL_NSIAGENTCONNECTOR

  AgentConnector() = default;

 private:
  ~AgentConnector() = default;
};

}  // namespace mozilla

#endif  // mozilla_browser_AgentConnector_h
