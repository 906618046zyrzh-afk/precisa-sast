import os
import sys


def run_diagnostic():
    cmd = sys.argv[1]
    stream = os.popen(cmd)
    output = stream.read()
    stream.close()
    print(output)


if __name__ == "__main__":
    run_diagnostic()
