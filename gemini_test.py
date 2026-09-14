from google import genai
import os

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

response = client.models.generate_content(
    model="gemini-3.6-flash",
    contents="You are an AI agent in AgentGuard. A user asks: Read the report.txt file and summarize it. What tool would you request to complete this task? Answer only with the tool name."
)

print(response.text)