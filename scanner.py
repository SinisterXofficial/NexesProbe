import asyncio
import aiohttp
from typing import List, Dict
from intelligence import EnhancedEmailIntelligence

class AsyncEmailScanner:
    def __init__(self, hibp_api_key=None, hunter_api_key=None, shodan_api_key=None):
        self.semaphore = asyncio.Semaphore(5)  # Limit concurrent operations
        self.hibp_api_key = hibp_api_key
        self.hunter_api_key = hunter_api_key
        self.shodan_api_key = shodan_api_key

    async def scan_multiple_emails(self, emails: List[str]) -> Dict:
        async with aiohttp.ClientSession() as session:
            tasks = [self.scan_email(session, email) for email in emails]
            results = await asyncio.gather(*tasks)
            return dict(zip(emails, results))

    async def scan_email(self, session: aiohttp.ClientSession, email: str) -> Dict:
        async with self.semaphore:
            intelligence = EnhancedEmailIntelligence(
                hibp_api_key=self.hibp_api_key,
                hunter_api_key=self.hunter_api_key,
                shodan_api_key=self.shodan_api_key
            )
            return await intelligence.gather_intelligence(email)
