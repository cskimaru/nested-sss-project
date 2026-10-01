#!/usr/bin/env python3
import re

with open('src/core/nested_sss_parallel.py', 'r') as f:
    content = f.read()

# Add NumPy import
if 'NumPyXOREncryption' not in content:
    pos = content.find('from crypto.shamir_sss')
    end = content.find('\n', pos)
    content = content[:end+1] + 'from crypto.numpy_encryption import NumPyXOREncryption\n' + content[end+1:]
    print("✓ Added NumPy import")

# Replace SimpleEncryption
content = re.sub(r'self\.enc = SimpleEncryption\(\)', 'self.enc = NumPyXOREncryption(key_size=32)', content)
print("✓ Switched to NumPy encryption")

with open('src/core/nested_sss_parallel.py', 'w') as f:
    f.write(content)

print("\n✅ DONE! nested_sss_parallel.py now has NumPy encryption")
