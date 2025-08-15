import pandas as pd
from typing import Dict, List
import logging

class EmailDataAnalyzer:
    def __init__(self, results: List[Dict]):
        self.df = pd.DataFrame(results)
        self.logger = logging.getLogger(__name__)

    def generate_summary_report(self) -> Dict:
        """Generates a full summary report including stats, risk, and patterns."""
        self.logger.info("Generating full summary report.")
        if self.df.empty:
            return {"error": "No data available to generate a report."}

        return {
            'summary_stats': self.generate_summary_stats(),
            'risk_analysis': self.perform_risk_analysis(),
            'pattern_detection': self.detect_patterns()
        }

    def generate_summary_stats(self) -> Dict:
        """Generates basic summary statistics about the scanned data."""
        self.logger.info("Generating summary statistics.")
        if self.df.empty:
            return {"error": "No data for summary stats."}

        # Example of extracting a nested value: reputation score
        # This requires careful handling of missing keys or errors.
        def get_reputation_score(row):
            rep = row.get('reputation', {})
            if isinstance(rep, dict):
                return rep.get('score')
            return None

        # Create a series from the extracted scores for analysis
        reputation_scores = self.df['reputation'].apply(lambda x: x.get('score') if isinstance(x, dict) else None).dropna()

        return {
            'total_scanned': len(self.df),
            'reputation_score_stats': {
                'average': reputation_scores.mean(),
                'median': reputation_scores.median(),
                'min': reputation_scores.min(),
                'max': reputation_scores.max(),
            } if not reputation_scores.empty else 'Not available',
            'common_threats': self.analyze_common_threats()
        }

    def perform_risk_analysis(self) -> Dict:
        """Performs risk analysis based on aggregated data.
        This is a conceptual implementation. Real risk analysis would be more complex.
        """
        self.logger.info("Performing risk analysis.")
        if self.df.empty:
            return {"error": "No data to analyze for risk."}

        high_risk_emails = []
        risk_factors_summary = {}

        for index, row in self.df.iterrows():
            email_address = row.get("email", "Unknown Email")
            current_risk_score = 0
            factors = []

            # Example: Use reputation score if available
            reputation_info = row.get("reputation", {})
            if isinstance(reputation_info, dict):
                score = reputation_info.get("score")
                if isinstance(score, (int, float)):
                    # Invert score for risk (lower reputation score = higher risk contribution)
                    current_risk_score += (100 - score) / 2 # Max 50 points from reputation
                    factors.extend(reputation_info.get("factors", []))
            
            # Example: Breaches add to risk
            dark_web_leaks = row.get("dark_web_leaks", {})
            if isinstance(dark_web_leaks, dict):
                breaches = dark_web_leaks.get("breaches", {})
                if isinstance(breaches, dict) and not breaches.get("error") and breaches.get("message") != "No breaches found":
                    if isinstance(breaches, list) and len(breaches) > 0: # HIBP returns a list if found
                        current_risk_score += 20 * len(breaches) # 20 points per breach source
                        factors.append(f"Found in {len(breaches)} breach(es) (+{20*len(breaches)} risk points)")
                    elif isinstance(breaches, dict) and breaches.get("found_in_dark_market"): # Example for another type of breach check
                        current_risk_score += 30
                        factors.append("Found in dark market intelligence (+30 risk points)")
                
                pastes = dark_web_leaks.get("pastes", {})
                if isinstance(pastes, dict) and not pastes.get("error") and pastes.get("message") != "No paste site mentions found":
                    # Assuming h8mail output structure where results mean something was found
                    if pastes.get("results") or (isinstance(pastes, list) and len(pastes) > 0): 
                        current_risk_score += 15
                        factors.append("Mentioned in paste sites (+15 risk points)")

            # Domain security issues add to risk (e.g., no DMARC)
            domain_security = row.get("domain_security", {})
            if isinstance(domain_security, dict):
                dmarc_policy = domain_security.get("dmarc_policy", {})
                if isinstance(dmarc_policy, dict) and not dmarc_policy.get("found"):
                    current_risk_score += 10
                    factors.append("DMARC record not found or not protective (+10 risk points)")
                elif isinstance(dmarc_policy, dict) and dmarc_policy.get("found"):
                    policy = dmarc_policy.get("policy", {}).get("p", "").lower()
                    if policy == "none":
                        current_risk_score += 5
                        factors.append("DMARC policy is 'none' (+5 risk points)")

            # Normalize risk score (0-100)
            final_email_risk_score = max(0, min(100, int(current_risk_score)))

            if final_email_risk_score > 60: # Arbitrary threshold for high risk
                high_risk_emails.append({"email": email_address, "risk_score": final_email_risk_score, "factors": factors})
            
            # Aggregate factors for summary
            for factor in factors:
                # Simplified factor aggregation
                clean_factor = factor.split("(")[0].strip()
                risk_factors_summary[clean_factor] = risk_factors_summary.get(clean_factor, 0) + 1

        return {
            "high_risk_emails": sorted(high_risk_emails, key=lambda x: x["risk_score"], reverse=True),
            "risk_factors_summary": dict(sorted(risk_factors_summary.items(), key=lambda item: item[1], reverse=True))
        }

    def detect_patterns(self) -> Dict:
        """Detects common patterns in the scanned email data."""
        self.logger.info("Detecting patterns in email data.")
        if self.df.empty:
            return {"error": "No data to analyze for patterns."}

        patterns = {
            "common_domains": {},
            "common_isps": {},
            "breach_correlations": {},
            "geolocation_clusters": {}
        }

        # Common Domains
        if "email" in self.df.columns:
            try:
                domains = self.df["email"].apply(lambda x: x.split("@")[1] if isinstance(x, str) and "@" in x else None).dropna()
                patterns["common_domains"] = domains.value_counts().to_dict()
            except Exception as e:
                self.logger.error(f"Error analyzing common domains: {e}")
                patterns["common_domains"] = {"error": str(e)}

        # Common ISPs from Geolocation
        if "geolocation" in self.df.columns:
            try:
                isps = self.df["geolocation"].apply(lambda x: x.get("isp") if isinstance(x, dict) and x.get("isp") else None).dropna()
                patterns["common_isps"] = isps.value_counts().to_dict()
            except Exception as e:
                self.logger.error(f"Error analyzing common ISPs: {e}")
                patterns["common_isps"] = {"error": str(e)}
        
        # Basic Breach Correlations (e.g., domains frequently found in breaches)
        # This is a simplified example. More advanced analysis could be done.
        if "dark_web_leaks" in self.df.columns and "email" in self.df.columns:
            try:
                breached_domains = []
                for index, row in self.df.iterrows():
                    email = row.get("email")
                    leaks = row.get("dark_web_leaks", {})
                    if isinstance(leaks, dict):
                        # Check HIBP style breaches
                        hibp_breaches = leaks.get("breaches", {})
                        is_breached = False
                        if isinstance(hibp_breaches, list) and len(hibp_breaches) > 0:
                             is_breached = True
                        elif isinstance(hibp_breaches, dict) and not hibp_breaches.get("error") and hibp_breaches.get("message") != "No breaches found":
                            is_breached = True # Found in some other breach source
                        
                        if is_breached and email and isinstance(email, str) and "@" in email:
                            breached_domains.append(email.split("@")[1])
                
                if breached_domains:
                    patterns["breach_correlations"]["domains_in_breaches"] = pd.Series(breached_domains).value_counts().to_dict()
                else:
                    patterns["breach_correlations"]["domains_in_breaches"] = "No breached domains identified from data."
            except Exception as e:
                self.logger.error(f"Error analyzing breach correlations: {e}")
                patterns["breach_correlations"] = {"error": str(e)}

        # Geolocation Clusters (e.g., common countries)
        if "geolocation" in self.df.columns:
            try:
                countries = self.df["geolocation"].apply(lambda x: x.get("country") if isinstance(x, dict) and x.get("country") else None).dropna()
                patterns["geolocation_clusters"]["countries"] = countries.value_counts().to_dict()
            except Exception as e:
                self.logger.error(f"Error analyzing geolocation clusters: {e}")
                patterns["geolocation_clusters"] = {"error": str(e)}

        self.logger.info("Pattern detection complete.")
        return patterns

    def analyze_common_threats(self) -> Dict:
        """Analyzes and summarizes common threats found in the data.
        This is a conceptual implementation.
        """
        self.logger.info("Analyzing common threats.")
        if self.df.empty:
            return {"error": "No data to analyze for common threats."}

        common_threats = {
            "breached_emails_count": 0,
            "domains_on_blacklists": 0,
            "domains_with_expired_ssl": 0,
            "domains_without_dmarc": 0,
            "high_risk_reputation_emails": 0
        }
        unique_domains_on_blacklists = set()
        unique_domains_expired_ssl = set()
        unique_domains_no_dmarc = set()

        for index, row in self.df.iterrows():
            email_address = row.get("email", "Unknown")
            domain = email_address.split("@")[1] if isinstance(email_address, str) and "@" in email_address else None

            # Breached emails
            dark_web_leaks = row.get("dark_web_leaks", {})
            if isinstance(dark_web_leaks, dict):
                hibp_breaches = dark_web_leaks.get("breaches", {})
                is_breached = False
                if isinstance(hibp_breaches, list) and len(hibp_breaches) > 0:
                    is_breached = True
                elif isinstance(hibp_breaches, dict) and not hibp_breaches.get("error") and hibp_breaches.get("message") != "No breaches found":
                    is_breached = True
                if is_breached:
                    common_threats["breached_emails_count"] += 1
            
            # Domains on blacklists
            reputation_info = row.get("reputation", {})
            if isinstance(reputation_info, dict):
                spam_check = reputation_info.get("spam_blacklist_check", {})
                if isinstance(spam_check, dict) and spam_check.get("blacklisted") and domain:
                    unique_domains_on_blacklists.add(domain)
                
                # High risk reputation
                if reputation_info.get("score", 100) < 40: # Arbitrary threshold for high risk reputation
                    common_threats["high_risk_reputation_emails"] +=1

            # Domains with expired SSL
            domain_security = row.get("domain_security", {})
            if isinstance(domain_security, dict):
                ssl_info = domain_security.get("ssl_info", {})
                if isinstance(ssl_info, dict) and ssl_info.get("is_expired") and domain:
                    unique_domains_expired_ssl.add(domain)
                
                # Domains without DMARC
                dmarc_policy = domain_security.get("dmarc_policy", {})
                if isinstance(dmarc_policy, dict) and not dmarc_policy.get("found") and domain:
                    unique_domains_no_dmarc.add(domain)

        common_threats["domains_on_blacklists"] = len(unique_domains_on_blacklists)
        common_threats["domains_with_expired_ssl"] = len(unique_domains_expired_ssl)
        common_threats["domains_without_dmarc"] = len(unique_domains_no_dmarc)
        
        self.logger.info(f"Common threats analysis complete: {common_threats}")
        return common_threats
