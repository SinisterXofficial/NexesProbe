# NexesProbe: Comprehensive Email Intelligence Tool

NexesProbe is a powerful command-line toolkit for email investigation, analysis, and communication. It provides a suite of tools to gather intelligence on email addresses, scan them for risks, and even manage email sending.

## Features

- **Email Information Gathering:** Investigate a single email for domain details, server info, breach status, reputation, and social media presence.
- **Asynchronous Batch Scanning:** Scan multiple emails concurrently for efficient analysis.
- **Email Client:** A simple client to log in to popular email providers (Gmail, Outlook, Yahoo) to send and read emails.
- **Mass Email Sender:** Send personalized bulk emails using templates and recipient lists from CSV or TXT files.

## Setup and Installation

To get NexesProbe running, you need to install its Python dependencies and set up the required external tools and API keys.

### 1. Install Python Dependencies

First, install all the required Python libraries using pip:

```bash
pip install -r requirements.txt
```

### 2. Install External Tools (Manual Step)

Some features depend on external command-line tools. You need to install `h8mail` for checking paste site leaks.

```bash
pip install h8mail
```

### 3. Download GeoIP Database (Manual Step)

The email geolocation feature requires the GeoLite2 City database from MaxMind.

1.  Download the `GeoLite2-City.mmdb` file from the [MaxMind website](https://dev.maxmind.com/geoip/geoip2/geolite2/).
2.  Place the downloaded `GeoLite2-City.mmdb` file in the root directory of this project (`/data/data/com.termux/files/home/nexes_probe/`).

### 4. Configure API Keys (Critical Step)

The intelligence-gathering features rely on several external APIs. You need to add your API keys to the configuration file.

1.  Open the `config.template.py` file.
2.  Copy it to a new file named `config.py`.
3.  Replace the placeholder values (e.g., `"YOUR_HIBP_API_KEY"`) with your actual API keys in the new `config.py` file.

```python
# config.py
HIBP_API_KEY = "YOUR_HAVE_I_BEEN_PWNED_API_KEY"
HUNTER_API_KEY = "YOUR_HUNTER_IO_API_KEY"
SHODAN_API_KEY = "YOUR_SHODAN_API_KEY"
FULLCONTACT_API_KEY = "YOUR_FULLCONTACT_API_KEY" # Optional, for legacy class
```

## Disclaimer

This tool is intended for educational and professional purposes only. The author is not responsible for any misuse of this software. Users are expected to comply with all applicable laws and the terms of service of any third-party services used with this tool. Misuse of this tool for activities such as spamming, unauthorized reconnaissance, or any other illegal or unethical activity is strictly prohibited.

## How to Run

Once the setup is complete, you can run NexesProbe from your terminal.

### Interactive Menu

For most use cases, you can run the tool without any arguments to launch the interactive menu.

```bash
python main.py
```

The menu will guide you through the different functionalities, such as single email investigation, batch scanning, or using the email client.

### Direct Commands (Examples)

You can also run specific modules directly from the command line.

**Investigate a single email:**

```bash
python main.py --email example@email.com --output results
```

**Scan a list of emails asynchronously:**

```bash
python main.py --async-scan --emails-list "email1@example.com,email2@example.com" --output batch_results
```

**Run a mass email campaign:**

```bash
python main.py --mass-send \
    --smtp-server smtp.example.com \
    --smtp-port 587 \
    --smtp-user your_user \
    --recipients-file recipients.csv \
    --subject-template "An Update for {{name}}" \
    --body-template-file body.txt \
    --from-email sender@example.com
```

```