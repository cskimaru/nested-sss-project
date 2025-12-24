"""
Simple S3 client using requests library
Works with TrueNAS S3-compatible storage
"""
import requests
from typing import Optional
import json


class S3Client:
    """Minimal S3 client for TrueNAS"""
    
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str):
        self.endpoint = endpoint.rstrip('/')
        self.access_key = access_key
        self.secret_key = secret_key
        self.bucket = bucket
        
        # Disable proxy for local connections
        self.session = requests.Session()
        self.session.trust_env = False  # Don't use environment proxy settings
    
    def put_object(self, key: str, data: bytes) -> bool:
        """Upload object to S3"""
        url = f"{self.endpoint}/{self.bucket}/{key}"
        
        try:
            response = self.session.put(
                url,
                data=data,
                headers=self._get_headers('PUT', key, data),
                timeout=30,
                proxies={'http': None, 'https': None}  # Explicitly disable proxy
            )
            print(f"    PUT {url} -> {response.status_code}")
            return response.status_code in [200, 201]
        except Exception as e:
            print(f"    Upload failed: {e}")
            return False
    
    def get_object(self, key: str) -> Optional[bytes]:
        """Download object from S3"""
        url = f"{self.endpoint}/{self.bucket}/{key}"
        
        try:
            response = self.session.get(
                url,
                headers=self._get_headers('GET', key, b''),
                timeout=30,
                proxies={'http': None, 'https': None}  # Explicitly disable proxy
            )
            if response.status_code == 200:
                return response.content
            return None
        except Exception as e:
            print(f"    Download failed: {e}")
            return None
    
    def _get_headers(self, method: str, key: str, data: bytes) -> dict:
        """Generate basic headers (simplified auth)"""
        from datetime import datetime
        date = datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')
        
        return {
            'Host': self.endpoint.replace('http://', '').replace('https://', ''),
            'Date': date,
            'Content-Type': 'application/octet-stream',
            'Content-Length': str(len(data))
        }


if __name__ == "__main__":
    # Test with your TrueNAS config
    import yaml
    
    with open('config/csp_endpoints.yaml') as f:
        endpoints = yaml.safe_load(f)['endpoints']
    
    # Test first provider
    provider = endpoints[0]
    client = S3Client(
        provider['endpoint_url'],
        provider['access_key'],
        provider['secret_key'],
        provider['bucket']
    )
    
    print(f"Testing S3 connection to: {provider['name']}")
    print(f"Endpoint: {provider['endpoint_url']}")
    print(f"Bucket: {provider['bucket']}")
    print()
    
    # Try to upload test data
    test_data = b"Hello from S3 client!"
    print("Attempting upload...")
    success = client.put_object("test.txt", test_data)
    
    if success:
        print("✓ Upload successful!")
        
        # Try to download
        print("\nAttempting download...")
        downloaded = client.get_object("test.txt")
        if downloaded == test_data:
            print("✓ Download successful!")
            print("✓ Data verified!")
            print("\n🎉 S3 CLIENT WORKING!")
        else:
            print("✗ Download failed or data mismatch")
    else:
        print("✗ Upload failed")
