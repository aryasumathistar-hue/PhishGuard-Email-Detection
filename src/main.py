from analyzer import analyze_email


def main():

    print("\n" + "=" * 55)
    print("          PHISHING EMAIL DETECTION SYSTEM")
    print("=" * 55)

    print("\nEnter sender information:")
    sender_email = input("Sender Email: ").strip()

    print("\nEnter email headers (press Enter to skip):")

    reply_to = input("Reply-To: ").strip()
    return_path = input("Return-Path: ").strip()

    headers = {
        "From": sender_email,
        "Reply-To": reply_to,
        "Return-Path": return_path
    }

    print("\nEnter the email content:")
    email_text = input("Email: ").strip()

    if not email_text:
        print("\nError: Email content cannot be empty.")
        return

    result = analyze_email(email_text, sender_email, headers)

    print("\n" + "=" * 55)
    print("                 ANALYSIS RESULT")
    print("=" * 55)

    print(f"\nSender Email   : {sender_email or 'Not provided'}")
    print(f"Classification : {result['classification']}")
    print(f"Risk Score     : {result['risk_score']}/100")

    if result["reasons"]:
        print("\nDetected Indicators:")
        for reason in result["reasons"]:
            print(f"- {reason}")
    else:
        print("\nNo suspicious indicators detected.")

    print("\n" + "=" * 55)
    print("                ANALYSIS COMPLETED")
    print("=" * 55)


if __name__ == "__main__":
    main()