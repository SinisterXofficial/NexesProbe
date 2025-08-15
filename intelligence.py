import subprocess
import whois
import email_validator
import requests
import json
import csv
import socket
import smtplib
import dns.resolver
from pydnsbl import DNSBLChecker
from datetime import datetime
import time
import sys
import asyncio
import aiohttp
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional
import geoip2.database
import shodan
from urllib.parse import urlparse
import ssl
import traceroute
import OpenSSL
import ipwhois
from bs4 import BeautifulSoup

class EnhancedEmailIntelligence:
    def __init__(self, hibp_api_key=None, hunter_api_key=None, shodan_api_key=None):
        self.hibp_api_key = hibp_api_key
        self.hunter_api_key = hunter_api_key
        self.shodan_api_key = shodan_api_key
        self.executor = ThreadPoolExecutor(max_workers=10)
        self.setup_logging()
        
    def setup_logging(self):
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            filename='email_intelligence.log'
        )
        self.logger = logging.getLogger(__name__)

    async def gather_intelligence(self, email: str) -> Dict:
        """Asynchronously gather comprehensive email intelligence"""
        tasks = [
            self.get_geolocation_info(email),
            self.check_dark_web_leaks(email),
            self.analyze_email_reputation(email),
            self.scan_social_media_presence(email),
            self.analyze_domain_security(email)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return self.compile_results(email, results)

    async def get_geolocation_info(self, email: str) -> Dict:
        domain = email.split('@')[1]
        try:
            ip = await self.resolve_domain_ip(domain)
            reader = geoip2.database.Reader('GeoLite2-City.mmdb')
            response = reader.city(ip)
            return {
                'city': response.city.name,
                'country': response.country.name,
                'latitude': response.location.latitude,
                'longitude': response.location.longitude,
                'isp': response.traits.isp
            }
        except geoip2.errors.AddressNotFoundError:
            self.logger.warning(f"Geolocation data not found for IP: {ip}")
            return {"error": "Geolocation data not found for this IP."}
        except geoip2.errors.FileNotFoundError:
            error_msg = "GeoLite2-City.mmdb database not found. Please download it from MaxMind (https://dev.maxmind.com/geoip/geoip2/geolite2/) and place it in the application's root directory."
            self.logger.error(error_msg)
            return {"error": error_msg}

    async def check_dark_web_leaks(self, email: str) -> Dict:
        """Check dark web databases for email leaks"""
        async with aiohttp.ClientSession() as session:
            tasks = [
                self.check_breach_database(session, email),
                self.check_paste_sites(session, email),
                self.check_dark_markets(session, email)
            ]
            results = await asyncio.gather(*tasks)
            return {
                'breaches': results[0],
                'pastes': results[1],
                'dark_markets': results[2]
            }

    async def analyze_email_reputation(self, email: str) -> Dict:
        domain = email.split('@')[1]
        reputation_score = 0
        factors = []

        # Analyze various reputation factors
        spam_blacklist_check = await self.check_spam_blacklists(domain)
        domain_age = await self.get_domain_age(domain)
        ssl_status = await self.check_ssl_certificate(domain)
        
        return {
            'reputation_score': self.calculate_reputation_score(
                spam_blacklist_check,
                domain_age,
                ssl_status
            ),
            'factors': factors,
            'last_updated': datetime.now().isoformat()
        }

    async def scan_social_media_presence(self, email: str) -> Dict:
        platforms = ['linkedin', 'twitter', 'github', 'facebook']
        results = {}
        
        async with aiohttp.ClientSession() as session:
            tasks = [self.check_platform(session, email, platform) 
                    for platform in platforms]
            results = await asyncio.gather(*tasks)
            
        return dict(zip(platforms, results))

    async def analyze_domain_security(self, email: str) -> Dict:
        domain = email.split('@')[1]
        security_info = {
            'dns_records': await self.get_dns_records(domain),
            # 'ssl_info': await self.get_ssl_info(domain), # Replaced with check_ssl_certificate
            'ssl_info': await self.check_ssl_certificate(domain),
            'spf_record': await self.check_spf_record(domain),
            'dkim_status': await self.check_dkim(domain),
            'dmarc_policy': await self.check_dmarc(domain)
        }
        return security_info

    # Missing method implementations (to be added as placeholders)
    async def check_breach_database(self, session: aiohttp.ClientSession, email: str) -> Dict | str:
        """Checks HaveIBeenPwned for breaches associated with the email."""
        if not self.hibp_api_key:
            self.logger.warning("HIBP API key not provided. Skipping breach check.")
            return {"error": "API key required for breach checking"}

        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
        headers = {
            'hibp-api-key': self.hibp_api_key,
            'user-agent': 'NexesProbe/2.0'
        }
        
        try:
            async with session.get(url, headers=headers, timeout=10) as response:
                if response.status == 200:
                    self.logger.info(f"Breaches found for {email}.")
                    return await response.json()
                elif response.status == 404:
                    self.logger.info(f"No breaches found for {email}.")
                    return {"message": "No breaches found"}
                else:
                    error_text = await response.text()
                    self.logger.error(f"Error checking HIBP for {email}: {response.status} - {error_text}")
                    return {"error": f"Error checking breaches: {response.status}", "details": error_text}
        except asyncio.TimeoutError:
            self.logger.error(f"Timeout checking HIBP for {email}")
            return {"error": "Timeout during HIBP check"}
        except aiohttp.ClientError as e:
            self.logger.error(f"Client error checking HIBP for {email}: {str(e)}")
            return {"error": f"Client error during HIBP check: {str(e)}"}
        except Exception as e:
            self.logger.error(f"Unexpected error checking HIBP for {email}: {str(e)}")
            return {"error": f"Unexpected error during HIBP check: {str(e)}"}

    async def check_paste_sites(self, session: aiohttp.ClientSession, email: str) -> Dict | str:
        """Checks for email mentions on paste sites using h8mail (via subprocess)."""
        # h8mail is a CLI tool. We will use subprocess to call it.
        # This is a simplified integration. For a production tool, a more robust solution
        # might involve direct API integrations if available or a dedicated pastebin scraping module.
        self.logger.info(f"Checking paste sites for {email} using h8mail.")
        try:
            # Ensure h8mail is installed and accessible in PATH or provide full path
            # The `-t` flag specifies the target emails, `-b` suppresses browser checks (faster)
            # `-l` specifies loose search (more results, potentially more FPs)
            # We will capture stdout and stderr.
            # Using asyncio.to_thread to run the blocking subprocess call
            proc = await asyncio.to_thread(
                subprocess.run,
                ["h8mail", "-t", email, "-b", "-l", "--json"], 
                capture_output=True, text=True, timeout=60 # Added timeout
            )

            if proc.returncode == 0 and proc.stdout:
                self.logger.info(f"h8mail found results for {email}.")
                try:
                    # h8mail with --json should output JSON directly
                    return json.loads(proc.stdout)
                except json.JSONDecodeError:
                    self.logger.error(f"Failed to parse h8mail JSON output for {email}: {proc.stdout}")
                    return {"error": "Failed to parse h8mail output", "details": proc.stdout}
            elif proc.stderr:
                self.logger.error(f"h8mail error for {email}: {proc.stderr}")
                return {"error": "Error running h8mail", "details": proc.stderr}
            else:
                self.logger.info(f"No paste site mentions found by h8mail for {email}.")
                return {"message": "No paste site mentions found"}

        except subprocess.TimeoutExpired:
            self.logger.error(f"Timeout running h8mail for {email}.")
            return {"error": "Timeout running h8mail"}
        except FileNotFoundError:
            error_msg = "h8mail command not found. Please ensure it is installed and in your system's PATH. You can install it via 'pip install h8mail' or your system's package manager."
            self.logger.error(error_msg)
            return {"error": error_msg}
        except Exception as e:
            self.logger.error(f"Unexpected error checking paste sites for {email} with h8mail: {str(e)}")
            return {"error": f"Unexpected error with h8mail: {str(e)}"}

    async def check_dark_markets(self, session: aiohttp.ClientSession, email: str) -> Dict | str:
        """Checks for email mentions on dark web marketplaces.
        This feature requires integration with specialized, often proprietary, dark web intelligence APIs.
        """
        self.logger.info(f"Dark market check for {email} - Not implemented (requires specialized API).")
        return {"status": "not_implemented", "message": "Dark market check requires a specialized API (e.g., DarkOwl, IPQualityScore) and is not implemented."}

    async def check_spam_blacklists(self, domain: str) -> Dict:
        """Checks the domain against common spam blacklists using pydnsbl."""
        self.logger.info(f"Checking spam blacklists for domain: {domain}")
        results = {"blacklisted": False, "details": [], "checked_blacklists": []}
        try:
            # pydnsbl's DNSBLChecker is synchronous, so we run it in a thread
            checker = DNSBLChecker()
            
            # Resolve domain to IP first, as many DNSBLs work with IPs
            # For simplicity, we'll take the first resolved IP. A more robust solution
            # might check all resolved IPs or focus on MX record IPs.
            try:
                ip_addresses = await asyncio.to_thread(socket.gethostbyname_ex, domain)
                # ip_addresses is a tuple (hostname, aliaslist, ipaddrlist)
                # We'll check the first IP in the ipaddrlist
                if ip_addresses[2]:
                    target_ip = ip_addresses[2][0]
                    self.logger.info(f"Resolved {domain} to {target_ip} for DNSBL check.")
                    
                    # Run the synchronous check in a thread
                    check_result = await asyncio.to_thread(checker.check_ip, target_ip)
                    
                    results["checked_blacklists"] = [provider.host for provider in checker.providers]
                    if check_result.blacklisted:
                        results["blacklisted"] = True
                        for detection in check_result.detected_by:
                            results["details"].append({
                                "blacklist": detection[0],
                                "categories": detection[1] if len(detection) > 1 else []
                            })
                        self.logger.warning(f"Domain/IP {domain}/{target_ip} is blacklisted by: {check_result.detected_by}")
                    else:
                        self.logger.info(f"Domain/IP {domain}/{target_ip} is not found in checked blacklists.")
                else:
                    self.logger.warning(f"Could not resolve {domain} to an IP address for DNSBL check.")
                    results["error"] = f"Could not resolve {domain} to an IP address."
                    return results

            except socket.gaierror as e:
                self.logger.error(f"DNS resolution failed for {domain}: {str(e)}")
                results["error"] = f"DNS resolution failed for {domain}: {str(e)}"
                return results
            except Exception as e:
                self.logger.error(f"Error during IP resolution or DNSBL check for {domain}: {str(e)}")
                results["error"] = f"Error during IP resolution or DNSBL check: {str(e)}"
                return results

        except Exception as e:
            self.logger.error(f"Failed to check spam blacklists for {domain}: {str(e)}")
            results["error"] = f"Failed to check spam blacklists: {str(e)}"
        
        return results

    async def get_domain_age(self, domain: str) -> Dict | int:
        """Calculates the age of the domain based on WHOIS creation date."""
        self.logger.info(f"Calculating domain age for: {domain}")
        try:
            # The python-whois library is synchronous, run in a thread
            domain_info = await asyncio.to_thread(whois.whois, domain)
            
            if domain_info and domain_info.creation_date:
                # creation_date can be a list or a single datetime object
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0] # Take the first one if multiple
                
                if isinstance(creation_date, datetime):
                    now = datetime.now()
                    age = now - creation_date
                    self.logger.info(f"Domain {domain} age: {age.days} days.")
                    return {"days": age.days, "creation_date": str(creation_date)}
                else:
                    self.logger.warning(f"Could not determine creation date format for {domain}: {creation_date}")
                    return {"error": "Could not determine creation date format", "raw_date": str(creation_date)}
            else:
                self.logger.warning(f"No creation date found for domain {domain} in WHOIS data.")
                return {"error": "No creation date found in WHOIS data"}
        except whois.parser.PywhoisError as e:
            self.logger.error(f"WHOIS lookup failed for {domain} (PywhoisError): {str(e)}")
            # This can happen for some TLDs or if whois server is unavailable
            return {"error": f"WHOIS lookup failed: {str(e)}"}
        except Exception as e:
            self.logger.error(f"Failed to get domain age for {domain}: {str(e)}")
            return {"error": f"Failed to get domain age: {str(e)}"}

    async def check_ssl_certificate(self, domain: str) -> Dict:
        """Fetches and analyzes the SSL certificate for the given domain (port 443)."""
        self.logger.info(f"Checking SSL certificate for: {domain}")
        try:
            # ssl.get_server_certificate is synchronous, run in a thread
            # The EmailInfoGatherer._get_ssl_info method can be adapted here.
            # Ensure PyOpenSSL is used for detailed parsing.
            
            addr = (domain, 443)
            
            # Fetch certificate
            try:
                cert_pem = await asyncio.to_thread(ssl.get_server_certificate, addr, timeout=10)
            except socket.timeout:
                self.logger.error(f"Timeout getting SSL certificate for {domain}.")
                return {"error": "Timeout getting SSL certificate"}
            except ssl.SSLError as e:
                self.logger.error(f"SSL error for {domain}: {str(e)}")
                # Common errors: certificate verify failed, unknown protocol, etc.
                return {"error": f"SSL error: {str(e)}"}
            except ConnectionRefusedError:
                self.logger.warning(f"Connection refused on port 443 for {domain}. No SSL certificate to check.")
                return {"error": "Connection refused on port 443"}
            except socket.gaierror:
                self.logger.error(f"Could not resolve hostname {domain} for SSL check.")
                return {"error": f"Could not resolve hostname: {domain}"}
            except (socket.timeout, ssl.SSLError, ConnectionRefusedError, socket.gaierror) as e:
                self.logger.error(f"Error getting SSL certificate for {domain}: {str(e)}")
                return {"error": f"Error retrieving SSL certificate: {str(e)}"}

            # Parse certificate
            try:
                x509 = await asyncio.to_thread(OpenSSL.crypto.load_certificate, OpenSSL.crypto.FILETYPE_PEM, cert_pem)
                
                issuer = {k.decode("utf-8"): v.decode("utf-8") for k, v in x509.get_issuer().get_components()}
                subject = {k.decode("utf-8"): v.decode("utf-8") for k, v in x509.get_subject().get_components()}
                
                # Get Subject Alternative Names (SANs)
                sans = []
                for i in range(x509.get_extension_count()):
                    ext = x509.get_extension(i)
                    if ext.get_short_name() == b"subjectAltName":
                        sans_str = str(ext)
                        # Basic parsing, a more robust parser might be needed for complex SANs
                        sans = [s.strip() for s in sans_str.split(",") if s.strip().startswith("DNS:")]
                        sans = [s.replace("DNS:", "") for s in sans]
                        break
                
                not_after_str = x509.get_notAfter().decode("ascii")
                not_before_str = x509.get_notBefore().decode("ascii")
                
                # Convert to datetime objects for easier comparison/validation
                try:
                    expires_dt = datetime.strptime(not_after_str, "%Y%m%d%H%M%SZ")
                    valid_from_dt = datetime.strptime(not_before_str, "%Y%m%d%H%M%SZ")
                    is_expired = expires_dt < datetime.utcnow()
                except ValueError:
                    expires_dt = not_after_str # Keep as string if parsing fails
                    valid_from_dt = not_before_str
                    is_expired = None # Cannot determine

                cert_info = {
                    "issuer": issuer,
                    "subject": subject,
                    "serial_number": str(x509.get_serial_number()),
                    "version": x509.get_version(),
                    "valid_from": str(valid_from_dt),
                    "expires": str(expires_dt),
                    "is_expired": is_expired,
                    "signature_algorithm": x509.get_signature_algorithm().decode("utf-8"),
                    "public_key_type": OpenSSL.crypto.PKey(x509.get_pubkey()).type(), # e.g. RSA, DSA, EC
                    "subject_alternative_names": sans,
                    "pem": cert_pem # Optionally include the PEM if needed
                }
                self.logger.info(f"Successfully parsed SSL certificate for {domain}.")
                return cert_info
            except (OpenSSL.crypto.Error, ValueError) as e:
                self.logger.error(f"Failed to parse SSL certificate for {domain}: {str(e)}")
                return {"error": f"Failed to parse SSL certificate: {str(e)}", "pem_retrieved": bool(cert_pem)}

        except Exception as e:
            self.logger.error(f"Unexpected error checking SSL certificate for {domain}: {str(e)}")
            return {"error": f"Unexpected error checking SSL certificate: {str(e)}"}

    def calculate_reputation_score(self, spam_blacklist_result: Dict, domain_age_result: Dict, ssl_certificate_result: Dict, factors: List[str]) -> Dict:
        """Calculates a reputation score based on various factors.
        Score ranges from 0 to 100.
        Modifies the 'factors' list in place with explanations.
        """
        self.logger.info("Calculating reputation score.")
        score = 70  # Start with a neutral-positive base score

        # 1. Spam Blacklist Check
        if spam_blacklist_result and not spam_blacklist_result.get("error"):
            if spam_blacklist_result.get("blacklisted"):
                score -= 30
                detected_by = [item["blacklist"] for item in spam_blacklist_result.get("details", [])]
                factors.append(f"Domain/IP listed on spam blacklists: {', '.join(detected_by)} (-30 points)")
                if len(detected_by) > 2:
                    score -=10 # Extra penalty for multiple listings
                    factors.append(f"Listed on multiple ({len(detected_by)}) blacklists (-10 additional points)")
            else:
                score += 5
                factors.append("Domain/IP not found on checked spam blacklists (+5 points)")
        elif spam_blacklist_result and spam_blacklist_result.get("error"):
            score -= 5 # Penalty for being unable to check
            factors.append(f"Could not perform spam blacklist check: {spam_blacklist_result.get('error')} (-5 points)")

        # 2. Domain Age
        if domain_age_result and not domain_age_result.get("error"):
            days = domain_age_result.get("days")
            if isinstance(days, int):
                if days < 30:
                    score -= 20
                    factors.append(f"Domain is very new ({days} days old) (-20 points)")
                elif days < 180:
                    score -= 10
                    factors.append(f"Domain is relatively new ({days} days old) (-10 points)")
                elif days > 365:
                    score += 5
                    factors.append(f"Domain is well-established ({days} days old) (+5 points)")
                else:
                    factors.append(f"Domain age is {days} days (neutral impact)")
            else:
                 factors.append(f"Domain age could not be determined numerically (neutral impact on score from age)")
        elif domain_age_result and domain_age_result.get("error"):
            score -= 5 # Penalty for being unable to check
            factors.append(f"Could not determine domain age: {domain_age_result.get('error')} (-5 points)")

        # 3. SSL Certificate Status
        if ssl_certificate_result and not ssl_certificate_result.get("error"):
            if ssl_certificate_result.get("is_expired"):
                score -= 20
                factors.append(f"SSL certificate is expired (-20 points)")
            elif not ssl_certificate_result.get("issuer") or not ssl_certificate_result.get("subject"):
                score -=15 # Should not happen if no error, but as a safeguard
                factors.append(f"SSL certificate data incomplete (-15 points)")
            else:
                # Check for common CAs vs self-signed (simplified check)
                # A more robust check would involve a list of trusted CAs
                issuer_cn = ssl_certificate_result.get("issuer", {}).get("CN", "").lower()
                subject_cn = ssl_certificate_result.get("subject", {}).get("CN", "").lower()
                if issuer_cn == subject_cn and "self-signed" not in issuer_cn: # Basic self-signed heuristic
                    # This heuristic is weak. Real check needs more.
                    # For now, we assume if not expired and no error, it's generally okay.
                    pass # No specific penalty for basic self-signed here, covered by general SSL presence
                
                score += 10
                factors.append("Valid SSL certificate present (+10 points)")
                
                # Check expiration proximity
                expires_str = ssl_certificate_result.get("expires")
                try:
                    # Ensure expires_dt is a datetime object
                    if isinstance(expires_str, str):
                        # Attempt to parse if it's still a string (e.g. from '%Y%m%d%H%M%SZ' or already parsed to ISO format)
                        try:
                            expires_dt = datetime.strptime(expires_str, "%Y-%m-%d %H:%M:%S") # Assuming it was stored as this string
                        except ValueError:
                            try:
                                expires_dt = datetime.strptime(expires_str, "%Y%m%d%H%M%SZ")
                            except ValueError:
                                expires_dt = None # Cannot parse
                    elif isinstance(expires_str, datetime):
                        expires_dt = expires_str
                    else:
                        expires_dt = None

                    if expires_dt:
                        days_to_expiry = (expires_dt - datetime.utcnow()).days
                        if days_to_expiry < 0: # Already handled by is_expired
                            pass 
                        elif days_to_expiry < 30:
                            score -= 5
                            factors.append(f"SSL certificate expires soon (in {days_to_expiry} days) (-5 points)")
                except Exception as e:
                    self.logger.warning(f"Could not parse SSL expiry for proximity check: {e}")

        elif ssl_certificate_result and ssl_certificate_result.get("error"):
            error_msg = ssl_certificate_result.get("error", "Unknown SSL issue")
            if "Connection refused" in error_msg or "Timeout" in error_msg or "Could not resolve" in error_msg:
                score -= 25 # No SSL/TLS service or unreachable
                factors.append(f"No SSL/TLS service or domain unreachable for SSL check: {error_msg} (-25 points)")
            else:
                score -= 15 # Other SSL errors
                factors.append(f"SSL certificate error: {error_msg} (-15 points)")
        else: # Should not happen if called correctly
            score -=10
            factors.append("SSL certificate status unknown (-10 points)")

        # Normalize score to be between 0 and 100
        final_score = max(0, min(100, score))
        self.logger.info(f"Calculated reputation score: {final_score}")
        return {"score": final_score, "factors": factors}

    async def check_platform(self, session: aiohttp.ClientSession, email: str, platform: str) -> Dict:
        """Checks for email presence on a given social media platform.
        Note: Reliable checks for many platforms require dedicated APIs and API keys.
        """
        self.logger.info(f"Checking for {email} on {platform}.")
        result = {"platform": platform, "present": False, "profile_url": None, "error": None, "message": None}

        email_user = email.split("@")[0]

        if platform.lower() == "github":
            # Try searching by email via GitHub API (limited for unauthenticated)
            # Or check for common username patterns. This is a very basic check.
            try:
                # Search users by email (might not be effective for all emails due to privacy settings)
                api_url = f"https://api.github.com/search/users?q={email}+in:email"
                async with session.get(api_url, timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        if data.get("total_count", 0) > 0 and data.get("items"):
                            user_info = data["items"][0]
                            result["present"] = True
                            result["profile_url"] = user_info.get("html_url")
                            result["message"] = f"Potential GitHub profile found via email search: {result['profile_url']}"
                            self.logger.info(result["message"])
                            return result
                        else:
                            # Fallback: try checking for a user with the email prefix as username
                            # This is a common pattern but not guaranteed.
                            user_api_url = f"https://api.github.com/users/{email_user}"
                            async with session.get(user_api_url, timeout=10) as user_response:
                                if user_response.status == 200:
                                    user_data = await user_response.json()
                                    result["present"] = True
                                    result["profile_url"] = user_data.get("html_url")
                                    result["message"] = f"Potential GitHub profile found by username: {result['profile_url']}"
                                    self.logger.info(result["message"])
                                    return result
                                else:
                                    result["message"] = "No GitHub profile found via email search or common username pattern."
                                    self.logger.info(result["message"])
                                    return result
                    elif response.status == 403: # Rate limit likely
                        result["error"] = "GitHub API rate limit likely exceeded."
                        self.logger.warning(result["error"])
                        return result
                    else:
                        error_text = await response.text()
                        result["error"] = f"GitHub API error: {response.status} - {error_text}"
                        self.logger.error(result["error"])
                        return result
            except asyncio.TimeoutError:
                result["error"] = "Timeout during GitHub check."
                self.logger.error(result["error"])
                return result
            except aiohttp.ClientError as e:
                result["error"] = f"Client error during GitHub check: {str(e)}"
                self.logger.error(result["error"])
                return result
            except Exception as e:
                result["error"] = f"Unexpected error during GitHub check: {str(e)}"
                self.logger.error(result["error"])
                return result

        elif platform.lower() in ["linkedin", "twitter", "facebook"]:
            result["present"] = False
            result["message"] = (
                f"Checking {platform} for {email} is not implemented. It typically requires a dedicated third-party API "
                f"(e.g., FullContact, PeopleDataLabs, or platform-specific developer APIs if available for this purpose) "
                f"and an API key."
            )
            self.logger.info(result["message"])
            return result
        else:
            result["error"] = f"Platform {platform} check not implemented."
            self.logger.warning(result["error"])
            return result

        return result # Should be unreachable if logic is correct, but as a fallback

    async def get_dns_records(self, domain: str) -> Dict:
        """Fetches various DNS records for the given domain."""
        self.logger.info(f"Fetching DNS records for: {domain}")
        records = {}
        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]
        
        for record_type in record_types:
            try:
                # dns.resolver.resolve is synchronous, run in a thread
                answers = await asyncio.to_thread(dns.resolver.resolve, domain, record_type)
                records[record_type] = []
                for rdata in answers:
                    if record_type == "MX":
                        records[record_type].append({"preference": rdata.preference, "exchange": str(rdata.exchange)})
                    elif record_type == "SOA":
                        records[record_type].append({
                            "mname": str(rdata.mname),
                            "rname": str(rdata.rname),
                            "serial": rdata.serial,
                            "refresh": rdata.refresh,
                            "retry": rdata.retry,
                            "expire": rdata.expire,
                            "minimum": rdata.minimum
                        })
                    elif record_type == "TXT":
                        # TXT records can be list of bytes, decode them
                        records[record_type].extend([b.decode("utf-8", errors="replace") for b in rdata.strings])
                    else:
                        records[record_type].append(str(rdata))
                if records[record_type]:
                     self.logger.info(f"Found {record_type} records for {domain}.")
                else:
                    self.logger.info(f"No {record_type} records found for {domain}.")
                    records[record_type] = ["No records found"]

            except dns.resolver.NoAnswer:
                self.logger.info(f"No {record_type} records found for {domain} (NoAnswer).")
                records[record_type] = ["No records found (NoAnswer)"]
            except dns.resolver.NXDOMAIN:
                self.logger.error(f"Domain {domain} does not exist (NXDOMAIN) when querying for {record_type}.")
                records[record_type] = ["Domain does not exist (NXDOMAIN)"]
                # If NXDOMAIN for one type, likely for all, could break early
                # For now, we continue to try other record types for completeness, though it might be redundant.
            except dns.resolver.Timeout:
                self.logger.warning(f"Timeout querying {record_type} records for {domain}.")
                records[record_type] = ["Timeout during DNS query"]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout, dns.exception.DNSException) as e:
                self.logger.error(f"DNS exception for {record_type} records for {domain}: {str(e)}")
                records[record_type] = [f"DNS error: {str(e)}"]
            except Exception as e:
                self.logger.error(f"Unexpected error fetching {record_type} records for {domain}: {str(e)}")
                records[record_type] = [f"Unexpected error: {str(e)}"]
        
        return records

    async def get_ssl_info(self, domain):
        # Placeholder implementation
        return {}

    async def check_spf_record(self, domain: str) -> Dict:
        """Checks for SPF records (TXT records starting with 'v=spf1') for the domain."""
        self.logger.info(f"Checking SPF record for: {domain}")
        spf_records_found = []
        try:
            txt_records = await asyncio.to_thread(dns.resolver.resolve, domain, "TXT")
            for record in txt_records:
                for string_part in record.strings:
                    decoded_string = string_part.decode("utf-8", errors="replace")
                    if decoded_string.startswith("v=spf1"):
                        spf_records_found.append(decoded_string)
            
            if spf_records_found:
                self.logger.info(f"Found SPF record(s) for {domain}: {spf_records_found}")
                return {"found": True, "records": spf_records_found}
            else:
                self.logger.info(f"No SPF record found for {domain}.")
                return {"found": False, "message": "No TXT record starting with v=spf1 found."}
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout) as e:
            self.logger.warning(f"DNS issue checking SPF for {domain}: {e}")
            return {"found": False, "error": f"DNS issue: {e}"}
        except Exception as e:
            self.logger.error(f"Error checking SPF record for {domain}: {str(e)}")
            return {"found": False, "error": f"Error checking SPF: {str(e)}"}

    async def check_dkim(self, domain: str, selectors: Optional[List[str]] = None) -> Dict:
        """Checks for DKIM records (TXT records at selector._domainkey.domain) for the domain.
        If no selectors are provided, checks a list of common selectors.
        """
        self.logger.info(f"Checking DKIM records for: {domain}")
        
        if selectors is None:
            common_selectors = ["default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mandrill", "sendgrid"] # Common selectors
        else:
            common_selectors = selectors

        dkim_results = {"selectors_checked": [], "found_records": []}

        for selector in common_selectors:
            dkim_domain = f"{selector}._domainkey.{domain}"
            dkim_results["selectors_checked"].append(dkim_domain)
            try:
                txt_records = await asyncio.to_thread(dns.resolver.resolve, dkim_domain, "TXT")
                for record in txt_records:
                    record_data = " ".join([s.decode("utf-8", errors="replace") for s in record.strings])
                    if "v=DKIM1" in record_data:
                        dkim_results["found_records"].append({
                            "selector": selector,
                            "record_domain": dkim_domain,
                            "record_data": record_data
                        })
                        self.logger.info(f"Found DKIM record for {dkim_domain}: {record_data}")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout) as e:
                self.logger.info(f"DNS issue for DKIM selector {dkim_domain}: {e}")
            except Exception as e:
                self.logger.error(f"Error checking DKIM for {dkim_domain}: {str(e)}")
                dkim_results.setdefault("errors", []).append(f"Error for {dkim_domain}: {str(e)}")
        
        if dkim_results["found_records"]:
            return {"dkim_configured": True, "details": dkim_results}
        else:
            message = "No DKIM records found for common selectors."
            if selectors: # If specific selectors were provided and none found
                message = f"No DKIM records found for specified selectors: {', '.join(selectors)}."
            self.logger.info(message)
            return {"dkim_configured": False, "message": message, "details": dkim_results}

    async def check_dmarc(self, domain: str) -> Dict:
        """Checks for DMARC record (TXT record at _dmarc.domain)."""
        self.logger.info(f"Checking DMARC record for: {domain}")
        dmarc_domain = f"_dmarc.{domain}"
        try:
            txt_records = await asyncio.to_thread(dns.resolver.resolve, dmarc_domain, "TXT")
            dmarc_records_found = []
            for record in txt_records:
                for string_part in record.strings:
                    decoded_string = string_part.decode("utf-8", errors="replace")
                    if decoded_string.startswith("v=DMARC1"):
                        dmarc_records_found.append(decoded_string)
            
            if dmarc_records_found:
                self.logger.info(f"Found DMARC record(s) for {domain}: {dmarc_records_found}")
                # Basic parsing of common DMARC tags
                parsed_policy = {}
                for rec in dmarc_records_found: # Usually only one DMARC record
                    tags = rec.split(";")
                    for tag in tags:
                        tag = tag.strip()
                        if "=" in tag:
                            key, value = tag.split("=", 1)
                            parsed_policy[key.strip()] = value.strip()
                return {"found": True, "records": dmarc_records_found, "policy": parsed_policy}
            else:
                self.logger.info(f"No DMARC record found for {domain} (no TXT record starting with v=DMARC1)." )
                return {"found": False, "message": "No TXT record starting with v=DMARC1 found."}
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.Timeout) as e:
            self.logger.info(f"DNS issue checking DMARC for {dmarc_domain}: {e}")
            return {"found": False, "message": f"DNS issue for {dmarc_domain}: {e}"}
        except Exception as e:
            self.logger.error(f"Error checking DMARC record for {domain}: {str(e)}")
            return {"found": False, "error": f"Error checking DMARC: {str(e)}"}

    def compile_results(self, email, results):
        # Compile and organize gathered intelligence
        return {
            'email': email,
            'geolocation': results[0],
            'dark_web_leaks': results[1],
            'reputation': results[2],
            'social_media': results[3],
            'domain_security': results[4]
        }

    async def resolve_domain_ip(self, domain: str) -> str:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self.executor,
            socket.gethostbyname,
            domain
        )
