import re

with open('app.py', 'r') as f:
    content = f.read()

# Add download route
download_route = """
@app.route('/download-bundle')
def download_bundle():
    import os
    from flask import send_file
    filepath = os.path.join(app.root_path, 'static', 'temp', 'agent1_caching.zip')
    if os.path.exists(filepath):
        return send_file(filepath, as_attachment=True)
    return "File not found", 404
"""
content = re.sub(r'# --- Route Definitions ---', download_route + '\n# --- Route Definitions ---', content)

with open('app.py', 'w') as f:
    f.write(content)
