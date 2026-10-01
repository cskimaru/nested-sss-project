# Compatibility shim — bridges old test API to current NestedSecretSharing
import sys
sys.path.insert(0, 'src')
from core.nested_sss import NestedSecretSharing

class NestedSecretSharingParallel(NestedSecretSharing):
    def __init__(self, config=None, max_workers=9, **kwargs):
        super().__init__()

    def upload_file_sequential(self, filepath):
        return self.upload(filepath, mode='sequential')

    def upload_file_parallel(self, filepath):
        return self.upload(filepath, mode='parallel')

    def download_file_sequential(self, filename, dest):
        return self.download(filename, dest, mode='sequential')

    def download_file_parallel(self, filename, dest):
        return self.download(filename, dest, mode='parallel')
