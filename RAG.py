import json
from google import genai

# 1. Configure Gemini API (New SDK)
# Put your API key here
API_KEY = "your ApI Key"

# Initialize the client
client = genai.Client(api_key=API_KEY)

# Use the model specified in your error message
MODEL_NAME = 'gemini-3.5-flash-lite' 

# 2. Load Knowledge Base
print("[1/3] Loading Knowledge Graph and CVE database...")
try:
    with open("cti_data.json", "r") as f:
        kb = json.load(f)
    print("Success: Database loaded.")
except FileNotFoundError:
    print("Error: 'cti_data.json' not found.")
    exit()

# 3. Retrieval Function
def retrieve_context(command):
    print(f"[2/3] Searching Knowledge Graph for: {command}")
    results = []
    
    for key, data in kb.items():
        if command.lower() in data['command'].lower() or command.lower() in data['name'].lower():
            results.append({
                "mitre_id": key,
                "technique": data['name'],
                "cve": data['cve']
            })
            
    if not results:
        return "No matching technique or CVE found in the database."
        
    context = ""
    for res in results:
        context += f"- MITRE Technique: {res['mitre_id']} ({res['technique']})\n"
        context += f"- Related CVE: {res['cve']}\n"
    return context

# 4. Generation Function
def analyze_attack(command):
    context = retrieve_context(command)
    
    prompt = f"""
    You are a Cybersecurity Analyst. An attacker executed this command on a Honeypot:
    Command: {command}
    
    Context from Knowledge Graph and CVE database:
    {context}
    
    Write a brief security report including:
    1. Attacker intent.
    2. MITRE ATT&CK Technique used.
    3. Related CVE.
    4. Defensive recommendation.
    """
    
    print("[3/3] Generating analysis with Gemini LLM...")
    
    # Using the new SDK syntax
    response = client.models.generate_content(
        model=MODEL_NAME,
        contents=prompt
    )
    
    print("\n" + "="*50)
    print(f"Security Report for: {command}")
    print("="*50)
    print(response.text)
    print("="*50 + "\n")

# 5. Live Test
if __name__ == "__main__":
    analyze_attack("whoami")
    analyze_attack("cat /etc/passwd")
    analyze_attack("Log4j")
