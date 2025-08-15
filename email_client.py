import smtplib
import imaplib
import email
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email.utils import formataddr
from email import encoders
import os
import json

class EmailClient:
    def __init__(self):
        self.email = None
        self.password = None
        self.smtp_server = None
        self.smtp_port = None
        self.imap_server = None
        self.imap_port = None
        self.connection = None
        self.providers = self.load_providers()

    def load_providers(self):
        try:
            with open('providers.json', 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def setup_email_provider(self, email):
        domain = email.split('@')[1].lower()
        for provider, settings in self.providers.items():
            if provider in domain:
                self.smtp_server = settings['smtp_server']
                self.smtp_port = settings['smtp_port']
                self.imap_server = settings['imap_server']
                self.imap_port = settings['imap_port']
                return True
        return False

    def login(self, email, password):
        self.email = email
        self.password = password
        if not self.setup_email_provider(email):
            print("Unsupported email provider")
            return False

        try:
            # Test SMTP connection
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(email, password)

            # Test IMAP connection
            self.connection = imaplib.IMAP4_SSL(self.imap_server)
            self.connection.login(email, password)
            return True
        except smtplib.SMTPException as e:
            print(f"Login failed: {str(e)}")
            return False
        except imaplib.IMAP4.error as e:
            print(f"Login failed: {str(e)}")
            return False

    def send_email(self, to_email, subject, body, attachments=None):
        try:
            msg = MIMEMultipart()
            msg['From'] = self.email
            msg['To'] = to_email
            msg['Subject'] = subject

            msg.attach(MIMEText(body, 'plain'))

            if attachments:
                for file_path in attachments:
                    if os.path.exists(file_path):
                        with open(file_path, 'rb') as attachment:
                            part = MIMEBase('application', 'octet-stream')
                            part.set_payload(attachment.read())
                            encoders.encode_base64(part)
                            part.add_header(
                                'Content-Disposition',
                                f'attachment; filename= {os.path.basename(file_path)}'
                            )
                            msg.attach(part)

            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.email, self.password)
                server.send_message(msg)
            return True
        except smtplib.SMTPException as e:
            print(f"Failed to send email: {str(e)}")
            return False

    def read_emails(self, folder='INBOX', limit=5):
        try:
            self.connection.select(folder)
            _, messages = self.connection.search(None, 'ALL')
            email_ids = messages[0].split()
            
            # Get the last 'limit' number of emails
            start_idx = max(0, len(email_ids) - limit)
            for i in range(start_idx, len(email_ids)):
                email_id = email_ids[i]
                _, msg_data = self.connection.fetch(email_id, '(RFC822)')
                email_body = msg_data[0][1]
                message = email.message_from_bytes(email_body)
                
                print('\n' + '='*50)
                print(f"From: {message['from']}")
                print(f"Subject: {message['subject']}")
                print(f"Date: {message['date']}")
                
                # Get email body
                if message.is_multipart():
                    for part in message.walk():
                        if part.get_content_type() == "text/plain":
                            print("\nBody:")
                            print(part.get_payload(decode=True).decode())
                            break
                else:
                    print("\nBody:")
                    print(message.get_payload(decode=True).decode())
        except imaplib.IMAP4.error as e:
            print(f"Error reading emails: {str(e)}")

    def logout(self):
        if self.connection:
            try:
                self.connection.logout()
            except:
                pass
