import re
import math
import random
import string


def load_wordlist(file_path):
    words = set()

    try:
        with open(file_path, "r", encoding="latin-1") as f:
            for line in f:
                words.add(line.strip().lower())

    except FileNotFoundError:
        print("Wordlist not found:", file_path)

    return words


COMMON_PASSWORDS = load_wordlist("rockyou.txt")


def calculate_entropy(password):

    charset = 0

    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        charset += 32

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)

    return round(entropy, 2)


def strength_score(password):

    score = 0

    if len(password) >= 8:
        score += 20
    if len(password) >= 12:
        score += 10

    if re.search(r"[A-Z]", password):
        score += 15
    if re.search(r"[a-z]", password):
        score += 15
    if re.search(r"[0-9]", password):
        score += 15
    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 15

    if password.lower() in COMMON_PASSWORDS:
        score = 0

    return min(score, 100)


def password_feedback(password):

    suggestions = []

    if len(password) < 12:
        suggestions.append("Use at least 12 characters")

    if not re.search(r"[A-Z]", password):
        suggestions.append("Add uppercase letters")

    if not re.search(r"[0-9]", password):
        suggestions.append("Add numbers")

    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        suggestions.append("Add special characters")

    if password.lower() in COMMON_PASSWORDS:
        suggestions.append("Password found in common breach wordlists")

    return suggestions


def generate_password(length=16):

    chars = string.ascii_letters + string.digits + "!@#$%^&*()"

    password = ''.join(random.choice(chars) for _ in range(length))

    return password


def check_wordlist(password):

    if password.lower() in COMMON_PASSWORDS:
        return True
    return False


def check_password(password):

    print("\nPassword Analysis")
    print("------------------")

    score = strength_score(password)
    entropy = calculate_entropy(password)

    print("Score:", score, "/100")
    print("Entropy:", entropy, "bits")

    if score < 40:
        print("Strength: Weak")
    elif score < 70:
        print("Strength: Moderate")
    else:
        print("Strength: Strong")

    if check_wordlist(password):
        print("\nWARNING: Password found in RockYou breach dataset")

    feedback = password_feedback(password)

    if feedback:
        print("\nSuggestions:")
        for item in feedback:
            print("-", item)


def main():

    while True:

        print("\n** ** ** * Yondu Security Tool * ** ** **")
        print("=========================================")
        print("1. Check password strength")
        print("2. Generate secure password")
        print("3. Bare Minimum Requirements")
        print("4. Exit")
        print("=========================================")

        choice = input("\nInput an Option: ")

        if choice == "1":

            password = input("Enter password: ")
            check_password(password)

        elif choice == "2":

            length = input("Password length (default 16): ")

            if length == "":
                length = 16
            else:
                length = int(length)

            print("\nGenerated Password:", generate_password(length))

        elif choice == "3":

            print("\nBare Minimum Password Requirements:")
            print("- At least 8 characters")
            print("- Contains uppercase letters")
            print("- Contains lowercase letters")
            print("- Contains numbers")
            print("- Contains special characters")

        elif choice == "4":

            print("Exiting...")
            return

        else:
            print("Invalid option. Please try again.")


if __name__ == "__main__":
    main()