import sys


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: tool.py <file>")
    content = open(sys.argv[1], "r", encoding="utf-8").read()
    print(len(content))


if __name__ == "__main__":
    main()
