import argparse
import os
import sys


def main():
    ap = argparse.ArgumentParser(prog="reconhive")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("RECONHIVE_PORT", 8080)))
    ap.add_argument("--i-know-what-im-doing", action="store_true",
                    help="allow binding to a non-loopback address (NOT recommended)")
    a = ap.parse_args()
    if a.host not in ("127.0.0.1", "localhost", "::1") and not a.i_know_what_im_doing:
        print("Refusing to bind to", a.host, "- ReconHive runs commands and must stay local.", file=sys.stderr)
        sys.exit(2)
    os.environ["RECONHIVE_PORT"] = str(a.port)
    import uvicorn
    uvicorn.run("app.main:app", host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
