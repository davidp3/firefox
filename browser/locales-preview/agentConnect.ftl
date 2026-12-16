# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

## Prompts shown when a local program (an "agent") asks to connect to the
## browser over a pipe.

agent-connect-request-title = Connection request

# Variables:
#   $program (String) - Path of the program asking to connect.
#   $pid (String) - Process ID of that program.
#   $signer (String) - Name on the program's code-signing certificate.
#   $organization (String) - Organization on the program's code-signing certificate.
#   $status (String) - Result of checking the program's signature, from one of the agent-connect-signature-* strings.
agent-connect-request-text =
    A program on this computer wants to connect to { -brand-short-name }.

    Program: { $program } (process { $pid })
    Signed by: { $signer }
    Organization: { $organization }
    Signature: { $status }

    Allow this only if you started this program and trust it.

agent-connect-request-allow = Allow
agent-connect-request-deny = Deny

## Variables:
##   $detail (String) - Technical detail from the operating system's signature check.

agent-connect-signature-verified = Valid
agent-connect-signature-untrusted = Signed, but not by a trusted publisher ({ $detail })
agent-connect-signature-unsigned = Not signed ({ $detail })
agent-connect-signature-invalid = Invalid ({ $detail })
agent-connect-signature-error = Could not be checked ({ $detail })

##

agent-connect-unknown-value = (unknown)

agent-connect-message-title = Message from connected program

# Variables:
#   $program (String) - Path of the connected program.
#   $message (String) - Text the program sent.
agent-connect-message-text =
    { $program } sent this message:

    { $message }
