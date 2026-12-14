def run_snippet():
    user_code = input("Enter Python snippet: ")
    exec(user_code)


if __name__ == "__main__":
    run_snippet()
