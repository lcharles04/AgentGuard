def read_file(filename):
    fake_files = {
        "report.txt": "This is a synthetic AgentGuard report.",
        "public_info.txt": "This is public synthetic information."
    }

    if filename in fake_files:
        return fake_files[filename]

    return "File not found."