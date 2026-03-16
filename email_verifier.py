import re
import dns.resolver
import smtplib
import argparse

# common disposable email domains
DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "10minutemail.com",
    "tempmail.com",
    "guerrillamail.com",
    "trashmail.com",
    "yopmail.com"
}

def validate_format(email):
    pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(pattern, email)


def check_disposable(domain):
    if domain.lower() in DISPOSABLE_DOMAINS:
        return True
    return False


def get_mx(domain):
    try:
        records = dns.resolver.resolve(domain, 'MX')
        return str(records[0].exchange)
    except:
        return None


def check_mailbox(email, mx_record):
    try:
        server = smtplib.SMTP(timeout=10)
        server.connect(mx_record)

        server.helo("test.com")
        server.mail("test@test.com")
        code, message = server.rcpt(email)

        server.quit()

        if code == 250:
            return "Mailbox exists or server accepted request"
        elif code == 550:
            return "Mailbox likely does not exist"
        else:
            return "Mailbox status unknown"

    except:
        return "SMTP check failed"


def verify_email(email):

    print("\nChecking:", email)

    if not validate_format(email):
        print("Invalid email format")
        return

    domain = email.split("@")[1]

    # disposable email detection
    if check_disposable(domain):
        print("Disposable Email Detected:", domain)
    else:
        print("Disposable Check: Passed")

    # MX record check
    mx = get_mx(domain)

    if not mx:
        print("Domain has no MX records")
        return

    print("MX Server:", mx)

    # mailbox existence test
    status = check_mailbox(email, mx)

    print("Mailbox Check:", status)


def main():

    parser = argparse.ArgumentParser(description="Email Verification Tool")
    parser.add_argument("-e", "--email", help="Email to verify")

    args = parser.parse_args()

    if args.email:
        verify_email(args.email)
    else:
        print("Use -e to provide an email")


if __name__ == "__main__":
    main()