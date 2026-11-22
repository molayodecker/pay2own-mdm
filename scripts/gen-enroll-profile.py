#!/usr/bin/env python3
"""Write the Pay2Own enrollment profile.

Reads SCEP_CHALLENGE and PUSH_TOPIC from the environment. The challenge is
written into the profile and is not printed.
"""

import argparse
import os
import plistlib
import sys
import uuid

SCEP_URL = "https://mdm.pay2own.com/scep"
MDM_URL = "https://mdm.pay2own.com/mdm"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the Pay2Own enrollment profile")
    parser.add_argument(
        "-o",
        "--output",
        default="enroll.mobileconfig",
        help="output path (gitignored when named enroll*.mobileconfig)",
    )
    args = parser.parse_args()

    challenge = os.environ.get("SCEP_CHALLENGE", "")
    topic = os.environ.get("PUSH_TOPIC", "")
    if not challenge or not topic:
        print("SCEP_CHALLENGE and PUSH_TOPIC must be set", file=sys.stderr)
        return 1

    scep_uuid = str(uuid.uuid4()).upper()
    profile = {
        "PayloadDisplayName": "Pay2Own",
        "PayloadIdentifier": "com.pay2own.mdm.enroll",
        "PayloadOrganization": "Pay2Own",
        "PayloadType": "Configuration",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadVersion": 1,
        "PayloadContent": [
            {
                "PayloadIdentifier": "com.pay2own.mdm.scep",
                "PayloadType": "com.apple.security.scep",
                "PayloadUUID": scep_uuid,
                "PayloadVersion": 1,
                "PayloadContent": {
                    "URL": SCEP_URL,
                    "Challenge": challenge,
                    "Key Type": "RSA",
                    "Key Usage": 5,
                    "Keysize": 2048,
                },
            },
            {
                "PayloadIdentifier": "com.pay2own.mdm",
                "PayloadType": "com.apple.mdm",
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadVersion": 1,
                "AccessRights": 8191,
                "CheckOutWhenRemoved": True,
                "IdentityCertificateUUID": scep_uuid,
                "ServerCapabilities": [
                    "com.apple.mdm.per-user-connections",
                    "com.apple.mdm.bootstraptoken",
                    "com.apple.mdm.token",
                ],
                "ServerURL": MDM_URL,
                "SignMessage": True,
                "Topic": topic,
            },
        ],
    }

    with open(args.output, "wb") as handle:
        plistlib.dump(profile, handle)

    print(f"wrote {args.output}")
    print(f"SCEP {SCEP_URL}")
    print(f"MDM {MDM_URL}")
    print(f"topic {topic}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
