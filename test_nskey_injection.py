import sys
from acme_nsupdate_tiny import sign

try:
    sign(keyfile="dummy", csrfile="dummy", directory_url="dummy", nskey="bad\nkey")
except ValueError as e:
    if "nskey" in str(e).lower():
        print("Success: Injection prevented")
        sys.exit(0)
    else:
        print(f"Failed: Unexpected ValueError: {e}")
        sys.exit(1)
except Exception as e:
    print(f"Failed: Did not prevent injection at the start of sign(). Raised: {type(e).__name__}")
    sys.exit(1)
else:
    print("Failed: No exception raised")
    sys.exit(1)
