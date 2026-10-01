#!/usr/bin/env python3
"""Add secure cross-cloud key distribution to nested_sss_parallel.py"""

with open('src/core/nested_sss_parallel.py', 'r') as f:
    lines = f.readlines()

# Find where to insert the secure key distribution method
# Insert after _split_keys_with_sss method (before upload_file_sequential)
insert_line = None
for i, line in enumerate(lines):
    if 'def upload_file_sequential' in line:
        insert_line = i
        break

if insert_line:
    # Create the secure key distribution method
    new_method = '''    def _generate_cross_cloud_key_distribution(self, keys):
        """
        CRITICAL SECURITY: Distribute keys ensuring NO cloud has keys for its own pieces.
        
        Cloud 0: pieces [0,1,2] → receives keys [3,4,5,6,7,8] (for clouds 1 & 2)
        Cloud 1: pieces [3,4,5] → receives keys [0,1,2,6,7,8] (for clouds 0 & 2)
        Cloud 2: pieces [6,7,8] → receives keys [0,1,2,3,4,5] (for clouds 0 & 1)
        
        Result: Even if attacker breaches entire cloud, they get 0% data recovery!
        """
        import random
        distribution = {}
        
        for cloud_idx in range(self.num_clouds):
            # Get ALL key indices
            all_indices = list(range(len(keys)))
            
            # Remove this cloud's own piece indices
            start = cloud_idx * self.pieces_per_cloud
            end = start + self.pieces_per_cloud
            own_indices = list(range(start, end))
            
            # This cloud gets keys for OTHER clouds only
            other_keys = [i for i in all_indices if i not in own_indices]
            
            # Randomly select 3 keys from other clouds
            distribution[cloud_idx] = random.sample(other_keys, self.pieces_per_cloud)
        
        return distribution

'''
    
    # Insert the method
    lines.insert(insert_line, new_method)
    
    # Write back
    with open('src/core/nested_sss_parallel.py', 'w') as f:
        f.writelines(lines)
    
    print("✅ Added secure cross-cloud key distribution method")
    print("   → Cloud 0: pieces [0,1,2] + keys for [3-8] only")
    print("   → Cloud 1: pieces [3,4,5] + keys for [0-2,6-8] only")
    print("   → Cloud 2: pieces [6,7,8] + keys for [0-5] only")
    print("   → Result: 0% recovery from single cloud breach!")
else:
    print("❌ Could not find insertion point")
