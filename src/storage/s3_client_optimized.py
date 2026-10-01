#!/usr/bin/env python3
"""
Optimized S3 Client - V2
- 20MB chunks (reduced overhead)
- Aggressive timeouts
- NO PROXY
"""

import os
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

class OptimizedS3Client:
    """High-performance S3 client for MinIO"""
    
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str):
        self.endpoint = endpoint
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        
        config = Config(
            max_pool_connections=100,
            connect_timeout=15,
            read_timeout=180,
            retries={'max_attempts': 5},
            s3={'addressing_style': 'path'},
            signature_version='s3v4',
            proxies={}
        )
        
        self.client = boto3.client(
            's3',
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=config,
            region_name='us-east-1'
        )
        
        # OPTIMIZED: 20MB chunks for better throughput
        self.multipart_threshold = 50 * 1024 * 1024
        self.multipart_chunksize = 20 * 1024 * 1024  # Increased from 10MB
    
    def put_object(self, key: str, data: bytes) -> bool:
        try:
            data_size = len(data)
            
            if data_size > self.multipart_threshold:
                return self._multipart_upload(key, data)
            else:
                return self._simple_upload(key, data)
                
        except Exception as e:
            print(f"Upload error for {key}: {e}")
            return False
    
    def _simple_upload(self, key: str, data: bytes) -> bool:
        try:
            self.client.put_object(Bucket=self.bucket, Key=key, Body=data)
            print(f"    PUT {self.endpoint}/{self.bucket}/{key} -> 200")
            return True
        except ClientError as e:
            print(f"    Upload failed: {e}")
            return False
    
    def _multipart_upload(self, key: str, data: bytes) -> bool:
        try:
            response = self.client.create_multipart_upload(
                Bucket=self.bucket,
                Key=key
            )
            upload_id = response['UploadId']
            
            parts = []
            part_number = 1
            offset = 0
            
            while offset < len(data):
                chunk_end = min(offset + self.multipart_chunksize, len(data))
                chunk = data[offset:chunk_end]
                
                part_response = self.client.upload_part(
                    Bucket=self.bucket,
                    Key=key,
                    PartNumber=part_number,
                    UploadId=upload_id,
                    Body=chunk
                )
                
                parts.append({
                    'PartNumber': part_number,
                    'ETag': part_response['ETag']
                })
                
                part_number += 1
                offset = chunk_end
            
            self.client.complete_multipart_upload(
                Bucket=self.bucket,
                Key=key,
                UploadId=upload_id,
                MultipartUpload={'Parts': parts}
            )
            
            print(f"    PUT {self.endpoint}/{self.bucket}/{key} -> 200 (multipart)")
            return True
            
        except Exception as e:
            try:
                self.client.abort_multipart_upload(
                    Bucket=self.bucket,
                    Key=key,
                    UploadId=upload_id
                )
            except:
                pass
            
            print(f"    Multipart upload failed: {e}")
            return False
    
    def get_object(self, key: str):
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
            return response['Body'].read()
        except ClientError:
            return None
