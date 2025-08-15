import smtplib
import ssl
import time
import pandas as pd
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr
from typing import Optional, Dict, List
import logging

class MassEmailSender:
    """Handles bulk email sending operations with personalization."""
    def __init__(self, smtp_server, smtp_port, smtp_username, smtp_password, use_ssl=True, logger=None):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.smtp_username = smtp_username
        self.smtp_password = smtp_password
        self.use_ssl = use_ssl
        self.recipients = []
        self.message_template_subject = ""
        self.message_template_body = ""
        self.logger = logger if logger else logging.getLogger(__name__)
        # Ensure a basic logger is available if none is provided
        if not self.logger.hasHandlers():
            logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")

    def load_recipients_from_file(self, file_path: str, email_column: str = "email", name_column: Optional[str] = None) -> bool:
        """Loads recipients from a CSV or TXT file.
        CSV should have an email_column. Optionally, a name_column for personalization.
        TXT file should have one email per line.
        Returns True on success, False on failure.
        """
        self.logger.info(f"Loading recipients from {file_path}")
        self.recipients = []
        try:
            if file_path.lower().endswith(".csv"):
                df = pd.read_csv(file_path)
                if email_column not in df.columns:
                    self.logger.error(f"Email column ''{email_column}'' not found in {file_path}.")
                    return False
                for index, row in df.iterrows():
                    email = row[email_column]
                    name = row.get(name_column) if name_column and name_column in df.columns else None
                    if email and isinstance(email, str) and "@" in email: # Basic email validation
                        self.recipients.append({"email": email, "name": name})
            elif file_path.lower().endswith(".txt"):
                with open(file_path, "r", encoding="utf-8") as f:
                    for line in f:
                        email = line.strip()
                        if email and "@" in email:
                            self.recipients.append({"email": email, "name": None})
            else:
                self.logger.error(f"Unsupported file type for recipients: {file_path}. Please use CSV or TXT.")
                return False
            
            if not self.recipients:
                self.logger.warning(f"No valid recipients loaded from {file_path}.")
                return False
            self.logger.info(f"Successfully loaded {len(self.recipients)} recipients.")
            return True
        except FileNotFoundError:
            self.logger.error(f"Recipient file not found: {file_path}")
            return False
        except pd.errors.EmptyDataError:
            self.logger.error(f"Recipient file is empty: {file_path}")
            return False
        except Exception as e:
            self.logger.error(f"Error loading recipients from {file_path}: {str(e)}")
            return False

    def load_message_template(self, subject_template: str, body_template_path: str) -> bool:
        """Loads the email subject template and body template from a file.
        Body template can contain placeholders like {{name}}.
        Returns True on success, False on failure.
        """
        self.logger.info(f"Loading message template. Subject: \"{subject_template}\", Body path: {body_template_path}")
        try:
            with open(body_template_path, "r", encoding="utf-8") as f:
                self.message_template_body = f.read()
            self.message_template_subject = subject_template
            self.logger.info("Message template loaded successfully.")
            return True
        except FileNotFoundError:
            self.logger.error(f"Message body template file not found: {body_template_path}")
            return False
        except Exception as e:
            self.logger.error(f"Error loading message template: {str(e)}")
            return False

    def send_bulk_email(self, from_email: str, from_name: Optional[str] = None, delay_seconds: int = 1) -> Dict:
        """Sends personalized emails to the loaded recipients.
        Returns a dictionary with sending status.
        """
        self.logger.info(f"Starting bulk email sending from {from_email}.")
        if not self.recipients:
            self.logger.error("No recipients loaded to send emails to.")
            return {"status": "failed", "message": "No recipients loaded", "sent_count": 0, "failed_count": 0, "errors": []}
        if not self.message_template_subject or not self.message_template_body:
            self.logger.error("Message template (subject or body) not loaded.")
            return {"status": "failed", "message": "Message template not loaded", "sent_count": 0, "failed_count": 0, "errors": []}

        sent_count = 0
        failed_count = 0
        errors_list = []

        try:
            if self.use_ssl:
                context = ssl.create_default_context()
                server = smtplib.SMTP_SSL(self.smtp_server, self.smtp_port, context=context)
            else:
                server = smtplib.SMTP(self.smtp_server, self.smtp_port)
                server.starttls() # Upgrade to TLS
            
            server.login(self.smtp_username, self.smtp_password)
            self.logger.info(f"Successfully logged into SMTP server: {self.smtp_server}")

            for recipient in self.recipients:
                try:
                    msg = MIMEMultipart()
                    
                    # Personalize subject and body
                    personalized_subject = self.message_template_subject
                    personalized_body = self.message_template_body
                    if recipient.get("name"):
                        personalized_subject = personalized_subject.replace("{{name}}", recipient["name"])
                        personalized_body = personalized_body.replace("{{name}}", recipient["name"])
                    # Add more placeholders as needed, e.g., {{email}}
                    personalized_subject = personalized_subject.replace("{{email}}", recipient["email"])
                    personalized_body = personalized_body.replace("{{email}}", recipient["email"])

                    msg["Subject"] = personalized_subject
                    msg["From"] = formataddr((from_name if from_name else from_email, from_email))
                    msg["To"] = recipient["email"]
                    
                    msg.attach(MIMEText(personalized_body, "plain")) # Assuming plain text, can be changed to "html"

                    server.sendmail(from_email, recipient["email"], msg.as_string())
                    self.logger.info(f"Email sent to {recipient['email']}")
                    sent_count += 1
                except Exception as e_send:
                    self.logger.error(f"Failed to send email to {recipient["email"]}: {str(e_send)}")
                    failed_count += 1
                    errors_list.append({"email": recipient["email"], "error": str(e_send)})
                
                time.sleep(delay_seconds) # Be respectful to the server

            server.quit()
            self.logger.info("SMTP server connection closed.")
            status_message = f"Bulk email sending complete. Sent: {sent_count}, Failed: {failed_count}."
            self.logger.info(status_message)
            return {"status": "completed", "message": status_message, "sent_count": sent_count, "failed_count": failed_count, "errors": errors_list}

        except smtplib.SMTPAuthenticationError as e_auth:
            self.logger.critical(f"SMTP Authentication failed for {self.smtp_username}: {str(e_auth)}")
            return {"status": "failed", "message": f"SMTP Authentication failed: {str(e_auth)}", "sent_count": sent_count, "failed_count": len(self.recipients) - sent_count, "errors": errors_list}
        except smtplib.SMTPException as e_smtp:
            self.logger.critical(f"SMTP error occurred: {str(e_smtp)}")
            return {"status": "failed", "message": f"SMTP error: {str(e_smtp)}", "sent_count": sent_count, "failed_count": len(self.recipients) - sent_count, "errors": errors_list}
        except Exception as e_general:
            self.logger.critical(f"An unexpected error occurred during bulk email sending: {str(e_general)}")
            return {"status": "failed", "message": f"Unexpected error: {str(e_general)}", "sent_count": sent_count, "failed_count": len(self.recipients) - sent_count, "errors": errors_list}
