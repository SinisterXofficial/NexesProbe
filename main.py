import argparse
import asyncio
import json
import logging
import getpass
from email_client import EmailClient
from intelligence import EnhancedEmailIntelligence
from scanner import AsyncEmailScanner
from analyzer import EmailDataAnalyzer
from mass_sender import MassEmailSender
from utils import print_logo, print_header, print_section, print_info, print_success, print_warning, print_error, clear_screen
import config
import csv

def email_client_menu(client):
    while True:
        clear_screen()
        print_section("Email Client Menu")
        print("1. Send Email")
        print("2. Read Recent Emails")
        print("3. Logout")
        print("4. Back to Main Menu")
        
        choice = input("\nEnter your choice (1-4): ")
        
        if choice == '1':
            print_section("Send Email")
            to_email = input("To: ")
            subject = input("Subject: ")
            print_info("Body (press Enter twice to finish):")
            body_lines = []
            while True:
                line = input()
                if line == "":
                    break
                body_lines.append(line)
            body = "\n".join(body_lines)
            
            attachments = []
            if input("Add attachments? (y/n):").lower() == 'y':
                while True:
                    file_path = input("Enter file path (or press Enter to finish): ")
                    if not file_path:
                        break
                    attachments.append(file_path)
            
            if client.send_email(to_email, subject, body, attachments):
                print_success("Email sent successfully!")
            else:
                print_error("Failed to send email.")
                
        elif choice == '2':
            print_section("Read Recent Emails")
            try:
                limit = int(input("How many recent emails to display? "))
                client.read_emails(limit=limit)
            except ValueError:
                print_error("Invalid input. Please enter a number.")
            
        elif choice == '3':
            client.logout()
            print_info("Logged out successfully")
            return True
            
        elif choice == '4':
            client.logout()
            return False
        
        input("\nPress Enter to continue...")

def main():
    parser = argparse.ArgumentParser(description="Comprehensive Email Intelligence, Client, and Mass Sender Tool")
    # Existing arguments
    parser.add_argument("--email", help="Email address to investigate for single scan or to use with client")
    parser.add_argument("--hibp-key", default=config.HIBP_API_KEY, help="Have I Been Pwned API key")
    parser.add_argument("--hunter-key", default=config.HUNTER_API_KEY, help="Hunter.io API key")
    parser.add_argument("--shodan-key", default=config.SHODAN_API_KEY, help="Shodan API key")
    parser.add_argument("--output", help="Output file name for intelligence gathering (without extension)")
    parser.add_argument("--format", choices=["json", "csv"], default="json", help="Output format for intelligence gathering")
    parser.add_argument("--async-scan", action="store_true", help="Enable async email scanning mode directly (requires --emails-list)")
    parser.add_argument("--emails-list", help="Comma-separated list of emails for async scanning mode")

    # Mass Email Sender Arguments
    parser.add_argument("--mass-send", action="store_true", help="Activate Mass Email Sending mode directly")
    parser.add_argument("--smtp-server", help="SMTP server address for mass sending")
    parser.add_argument("--smtp-port", type=int, help="SMTP server port for mass sending")
    parser.add_argument("--smtp-user", help="SMTP username for mass sending")
    parser.add_argument("--smtp-use-ssl", action="store_true", help="Use SSL for SMTP connection (default is StartTLS if not SSL)")
    parser.add_argument("--smtp-no-ssl", action="store_true", help="Explicitly disable SSL and use StartTLS for SMTP connection") # For clarity
    parser.add_argument("--recipients-file", help="Path to recipients file (CSV or TXT) for mass sending")
    parser.add_argument("--email-column", default="email", help="Column name for email addresses in CSV recipients file")
    parser.add_argument("--name-column", help="Optional column name for names in CSV recipients file for personalization")
    parser.add_argument("--subject-template", help='''Subject template for mass email (e.g., "Special Offer for {{name}}")''')
    parser.add_argument("--body-template-file", help='''Path to the email body template file (text file with placeholders like {{name}}, {{email}})''')
    parser.add_argument("--from-email", help="The sender email address for mass sending")
    parser.add_argument("--from-name", help="The sender name for mass sending (optional)")
    parser.add_argument("--send-delay", type=int, default=1, help="Delay in seconds between sending each email in a mass campaign (default: 1s)")

    args = parser.parse_args()

    # Setup basic logging if not already configured by a class
    if not logging.getLogger().hasHandlers():
        logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    logger = logging.getLogger(__name__)

    # Direct mode for async scan
    if args.async_scan and args.emails_list:
        logger.info("Running in direct asynchronous email scanning mode.")
        async def run_direct_async_scan():
            emails = [e.strip() for e in args.emails_list.split(",")]
            # Pass API keys to AsyncEmailScanner if it uses them, or to EnhancedEmailIntelligence it instantiates
            scanner = AsyncEmailScanner(
                hibp_api_key=args.hibp_key,
                hunter_api_key=args.hunter_key,
                shodan_api_key=args.shodan_key
            )
            results_list = await scanner.scan_multiple_emails(emails)
            
            analyzer = EmailDataAnalyzer(results_list)
            analysis_summary = analyzer.generate_summary_report()
            
            logger.info("Async Scan Direct Mode Results:")
            print(json.dumps(analysis_summary, indent=2))
            
            if args.output:
                output_file_path = f"{args.output}_async_summary.{args.format if args.format == 'json' else 'txt'}"
                try:
                    with open(output_file_path, "w") as f:
                        if args.format == "json":
                            json.dump(analysis_summary, f, indent=2)
                        else: # For CSV, a summary might be better as text or a structured CSV
                            # This part needs refinement if CSV output for summary is complex
                            f.write(json.dumps(analysis_summary, indent=2)) 
                    logger.info(f"Async scan summary exported to {output_file_path}")
                except Exception as e:
                    logger.error(f"Error exporting async scan summary: {e}")

        asyncio.run(run_direct_async_scan())
        return # Exit after direct mode

    # Direct mode for mass send
    if args.mass_send:
        logger.info("Running in direct mass email sending mode.")
        if not all([args.smtp_server, args.smtp_port, args.smtp_user, args.recipients_file, args.subject_template, args.body_template_file, args.from_email]):
            logger.error("Missing required arguments for direct mass sending. Need SMTP details, recipients, templates, and from_email.")
            parser.print_help()
            return

        smtp_password = getpass.getpass(f"Enter SMTP password for {args.smtp_user}: ")
        use_ssl_protocol = args.smtp_use_ssl # True if --smtp-use-ssl, False otherwise. StartTLS is default in class if not SSL.
        if args.smtp_no_ssl:
            use_ssl_protocol = False

        mass_sender = MassEmailSender(
            smtp_server=args.smtp_server,
            smtp_port=args.smtp_port,
            smtp_username=args.smtp_user,
            smtp_password=smtp_password,
            use_ssl=use_ssl_protocol, # True for SMTP_SSL, False for SMTP with STARTTLS
            logger=logger
        )
        if not mass_sender.load_recipients_from_file(args.recipients_file, args.email_column, args.name_column):
            return
        if not mass_sender.load_message_template(args.subject_template, args.body_template_file):
            return
        
        send_results = mass_sender.send_bulk_email(args.from_email, args.from_name, args.send_delay)
        logger.info(f"Mass sending attempt finished. Status: {send_results.get('status')}")
        print(json.dumps(send_results, indent=2))
        return # Exit after direct mode

    # Interactive Menu
    while True:
        clear_screen()
        print_logo()
        print_header("MAIN MENU")
        print("1. Email Information Gathering (Single Email)")
        print("2. Email Client (Login Required)")
        print("3. Asynchronous Email Scanning (Batch)")
        print("4. Mass Email Sending")
        print("5. Exit")
        
        choice = input("\nEnter your choice (1-5): ")
        
        if choice == "1":
            clear_screen()
            print_section("Email Information Gathering")
            email_to_check = args.email if args.email else input("Enter email address to investigate: ")
            
            intelligence_gatherer = EnhancedEmailIntelligence(
                hibp_api_key=args.hibp_key,
                hunter_api_key=args.hunter_key, 
                shodan_api_key=args.shodan_key
            )
            print_info("Gathering intelligence (this may take a moment)...")
            
            async def run_single_gather():
                results = await intelligence_gatherer.gather_intelligence(email_to_check)
                print_section("Intelligence Results")
                print(json.dumps(results, indent=2))
                
                if args.output:
                    output_file_path = f"{args.output}_single.{args.format}"
                    try:
                        with open(output_file_path, "w") as f:
                            if args.format == "json":
                                json.dump(results, f, indent=2)
                            elif args.format == "csv":
                                writer = csv.writer(f)
                                writer.writerow(["Category", "SubCategory", "Key", "Value"])
                                for cat, cat_data in results.items():
                                    if isinstance(cat_data, dict):
                                        for sub_cat, sub_data in cat_data.items():
                                            if isinstance(sub_data, dict):
                                                for k, v in sub_data.items():
                                                    writer.writerow([cat, sub_cat, k, str(v)])
                                            else:
                                                writer.writerow([cat, sub_cat, "value", str(sub_data)])
                                    else:
                                        writer.writerow([cat, "general", "value", str(cat_data)])
                        print_success(f"Results exported to {output_file_path}")
                    except Exception as e:
                        print_error(f"Error exporting results: {e}")
            asyncio.run(run_single_gather())

        elif choice == "2":
            clear_screen()
            print_section("Email Client Login")
            email_client = EmailClient()
            client_email = args.email if args.email else input("Email: ")
            password = getpass.getpass(f"Password for {client_email}: ")
            
            if email_client.login(client_email, password):
                print_success("Login successful!")
                input("Press Enter to continue to Email Client Menu...")
                if email_client_menu(email_client): 
                    continue 
            else:
                print_error("Login failed!")
                
        elif choice == "3":
            clear_screen()
            print_section("Asynchronous Email Scanning (Batch)")
            async def run_interactive_async_scan():
                emails_input = input("Enter emails to scan (comma-separated): ")
                emails = [e.strip() for e in emails_input.split(",")]
                if not emails or not emails[0]:
                    print_warning("No emails provided.")
                    return

                scanner = AsyncEmailScanner(
                    hibp_api_key=args.hibp_key,
                    hunter_api_key=args.hunter_key,
                    shodan_api_key=args.shodan_key
                )
                print_info("Starting batch scan (this may take a moment)...")
                results_list = await scanner.scan_multiple_emails(emails)
                
                analyzer = EmailDataAnalyzer(results_list)
                analysis_summary = analyzer.generate_summary_report()
                
                print_section("Async Scan Results Summary")
                print(json.dumps(analysis_summary, indent=2))
                if args.output:
                    output_file_path = f"{args.output}_async_summary_interactive.{args.format if args.format == 'json' else 'txt'}"
                    try:
                        with open(output_file_path, "w") as f:
                            if args.format == "json":
                                json.dump(analysis_summary, f, indent=2)
                            else:
                                f.write(json.dumps(analysis_summary, indent=2))
                        print_success(f"Async scan summary exported to {output_file_path}")
                    except Exception as e:
                        print_error(f"Error exporting async scan summary: {e}")                        
            asyncio.run(run_interactive_async_scan())

        elif choice == "4": 
            clear_screen()
            print_section("Mass Email Sending Setup")
            smtp_server = args.smtp_server if args.smtp_server else input("SMTP Server: ")
            smtp_port_str = input(f"SMTP Port (default 587 if not SSL, 465 if SSL): ")
            smtp_user = args.smtp_user if args.smtp_user else input("SMTP Username: ")
            smtp_password = args.smtp_password if args.smtp_password else getpass.getpass(f"SMTP Password for {smtp_user}: ")
            
            use_ssl_input = input("Use SSL for SMTP? (yes/no, default no - will use StartTLS): ").lower()
            use_ssl_protocol = True if use_ssl_input == "yes" else False
            if not smtp_port_str: 
                smtp_port = 465 if use_ssl_protocol else 587
            else:
                smtp_port = int(smtp_port_str)

            recipients_file = args.recipients_file if args.recipients_file else input("Path to recipients file (CSV or TXT): ")
            email_col = args.email_column
            name_col = args.name_column
            if recipients_file.lower().endswith(".csv"):
                if not args.email_column:
                     email_col = input("Email column name in CSV (default: email): ") or "email"
                if not args.name_column:
                    name_col_input = input("Name column name in CSV for personalization (optional, press Enter to skip): ")
                    name_col = name_col_input if name_col_input else None
            
            subject_template = args.subject_template if args.subject_template else input('''Subject template (e.g., "Update for {{name}}"): ''')
            body_template_file = args.body_template_file if args.body_template_file else input("Path to email body template file: ")
            from_email = args.from_email if args.from_email else input("Your Sender Email Address: ")
            from_name = args.from_name if args.from_name else input("Your Sender Name (optional): ")
            send_delay_str = input(f"Delay between emails in seconds (default: {args.send_delay}): ")
            send_delay = int(send_delay_str) if send_delay_str else args.send_delay

            mass_sender = MassEmailSender(
                smtp_server=smtp_server,
                smtp_port=smtp_port,
                smtp_username=smtp_user,
                smtp_password=smtp_password,
                use_ssl=use_ssl_protocol,
                logger=logger
            )

            if not mass_sender.load_recipients_from_file(recipients_file, email_col, name_col):
                print_error("Failed to load recipients. Please check the file and settings.")
            elif not mass_sender.load_message_template(subject_template, body_template_file):
                print_error("Failed to load message template. Please check the file and settings.")
            else:
                print_info("Starting mass email campaign...")
                send_results = mass_sender.send_bulk_email(from_email, from_name, send_delay)
                print_section("Mass Sending Report")
                print(f"Status: {send_results.get('status')}")
                print(f"Sent Count: {send_results.get('sent_count')}")
                print(f"Failed Count: {send_results.get('failed_count')}")
                if send_results.get('errors'):
                    print_error("Errors:")
                    for err in send_results['errors']:
                        print_error(f"  - Email: {err['email']}, Error: {err['error']}")
                if args.output:
                    report_file = f"{args.output}_mass_send_report.json"
                    try:
                        with open(report_file, "w") as f_report:
                            json.dump(send_results, f_report, indent=2)
                        print_success(f"Mass sending report saved to {report_file}")
                    except Exception as e_report:
                        print_error(f"Error saving mass sending report: {e_report}")

        elif choice == "5":
            print_info("Goodbye!")
            break
        else:
            print_warning("Invalid choice. Please try again.")
        
        input("\nPress Enter to return to the main menu...")

if __name__ == "__main__":
    main()
