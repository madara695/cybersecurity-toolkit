"""Command-line interface for the educational toolkit."""
from .reports import save_report
from .security import check_password_strength, check_url_safety, sha256_file


def main() -> None:
    while True:
        print("\n=== Cybersecurity Toolkit ===")
        print("1. Password strength checker")
        print("2. File SHA-256 integrity checker")
        print("3. Offline URL safety check")
        print("4. Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            password = input("Enter a sample password (checked locally, not saved): ")
            result = check_password_strength(password)
            print(f"Rating: {result['rating']} (score {result['score']}/6)")
            for tip in result["suggestions"]:
                print(f"- {tip}")
            if input("Save a local JSON report? (y/n): ").lower() == "y":
                print(f"Saved: {save_report('password_strength', result)}")

        elif choice == "2":
            path = input("Path to a file you own or may inspect: ").strip().strip('"')
            try:
                result = {"file": path, "sha256": sha256_file(path)}
                print(f"SHA-256: {result['sha256']}")
                print("Save this hash and compare it later to detect changes.")
                if input("Save a local JSON report? (y/n): ").lower() == "y":
                    print(f"Saved: {save_report('file_integrity', result)}")
            except (OSError, ValueError) as error:
                print(f"Error: {error}")

        elif choice == "3":
            url = input("Enter a URL (it will NOT be opened): ").strip()
            try:
                result = check_url_safety(url)
                print("Basic format:", "valid" if result["format_valid"] else "needs checking")
                for warning in result["warnings"]:
                    print(f"- {warning}")
                if not result["warnings"]:
                    print("No obvious warning patterns found. This does NOT prove the site is safe.")
                print(result["note"])
                if input("Save a local JSON report? (y/n): ").lower() == "y":
                    print(f"Saved: {save_report('url_heuristic', result)}")
            except ValueError as error:
                print(f"Error: {error}")

        elif choice == "4":
            print("Stay curious and practice safely!")
            break
        else:
            print("Please choose 1, 2, 3, or 4.")
