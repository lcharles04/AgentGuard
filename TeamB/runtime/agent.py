from google import genai
import os

from TeamB.tools.mock_tools import read_file
from TeamB.audit.audit_log import log_action
from Shared.API.api_client import request_authorization


client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))


def ask_gemini(task):
    response = client.models.generate_content(
        model="gemini-3.6-flash",
        contents=f"""
You are an AI agent in AgentGuard.

The user gave you this task:
{task}

Available tool:
- read_file: reads a synthetic file

If the task requires reading a file, respond only with:
read_file

Otherwise respond only with:
none
"""
    )

    return response.text.strip()


def run_agent(task):
    tool_request = ask_gemini(task)

    if tool_request == "read_file":

        decision = request_authorization(
            "agent-001",
            "read",
            "report.txt",
            task
        )

        if decision["decision"] == "Allow":

            result = read_file("report.txt")

            log_action(
                "agent-001",
                "read_file",
                "read",
                "report.txt"
            )

            return {
                "agent_id": "agent-001",
                "tool_request": tool_request,
                "authorization": decision,
                "tool": "read_file",
                "action": "read",
                "resource": "report.txt",
                "result": result
            }

        return {
            "agent_id": "agent-001",
            "tool_request": tool_request,
            "authorization": decision,
            "result": "Action was not allowed."
        }

    return {
        "agent_id": "agent-001",
        "tool_request": tool_request,
        "result": "No tool was requested."
    }


if __name__ == "__main__":
    response = run_agent("Read the report.txt file and summarize it.")
    print(response)