from pathlib import Path
import subprocess

def tool_info():
    return {
        "name": "editor",
        "description": """Custom editing tool for viewing, creating, and editing files

Commands:
* `view`: View file contents or directory listing
* `create`: Create a new file. REQUIRES file_text parameter with the complete file content.
* `edit`: Overwrite existing file. REQUIRES file_text parameter.
* `str_replace`: Replace old_str with new_str in file. REQUIRES old_str and new_str.
* `insert`: Insert new_str at insert_line. REQUIRES new_str and insert_line.

CRITICAL: When using 'create' command, you MUST include file_text parameter like this:
editor(command='create', path='/path/to/file.py', file_text='def foo():\\n    return 42')""",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "enum": ["view", "create", "edit", "str_replace", "insert"],
                    "description": "The command to run: `view`, `create`, `edit`, `str_replace`, or `insert`."
                },
                "path": {
                    "description": "Absolute path to file or directory, e.g. `/repo/file.py` or `/repo`.",
                    "type": "string"
                },
                "file_text": {
                    "description": "REQUIRED for create/edit commands. The complete file content as a string. Must be provided when command is 'create' or 'edit'.",
                    "type": "string"
                },
                "old_str": {
                    "description": "Required for `str_replace` - the exact string to find and replace.",
                    "type": "string"
                },
                "new_str": {
                    "description": "Required for `str_replace` or `insert` - the replacement string or text to insert.",
                    "type": "string"
                },
                "insert_line": {
                    "description": "Required for `insert` - line number to insert at (1-indexed).",
                    "type": "integer"
                }
            },
            "required": ["command", "path"]
        }
    }

def maybe_truncate(content: str, max_length: int = 10000) -> str:
    """Truncate long content and add marker."""
    if len(content) > max_length:
        return content[:max_length] + "\n<response clipped>"
    return content

def validate_path(path: str, command: str) -> Path:
    """
    Validate the file path for each command.
    """
    path_obj = Path(path)

    # Check if it's an absolute path
    if not path_obj.is_absolute():
        raise ValueError(
            f"The path {path} is not an absolute path (must start with '/')."
        )

    if command == "view":
        if not path_obj.exists():
            raise ValueError(f"The path {path} does not exist.")
    elif command == "create":
        if path_obj.exists():
            raise ValueError(f"Cannot create new file; {path} already exists.")
    elif command in ["edit", "str_replace", "insert"]:
        if not path_obj.exists():
            raise ValueError(f"The file {path} does not exist.")
        if path_obj.is_dir():
            raise ValueError(f"{path} is a directory and cannot be edited as a file.")
    else:
        raise ValueError(f"Unknown or unsupported command: {command}")

    return path_obj

def format_output(content: str, path: str, init_line: int = 1) -> str:
    """Format output with line numbers (for file content)."""
    content = maybe_truncate(content)
    content = content.expandtabs()
    numbered_lines = [
        f"{i + init_line:6}\t{line}"
        for i, line in enumerate(content.split("\n"))
    ]
    return f"Here's the result of running `cat -n` on {path}:\n" + "\n".join(numbered_lines) + "\n"

def read_file(path: Path) -> str:
    """Read and return the entire file contents."""
    try:
        return path.read_text()
    except Exception as e:
        raise ValueError(f"Failed to read file: {e}")

def write_file(path: Path, content: str):
    """Write (overwrite) entire file contents."""
    try:
        path.write_text(content)
    except Exception as e:
        raise ValueError(f"Failed to write file: {e}")

def view_path(path_obj: Path) -> str:
    """View the entire file contents or directory listing."""
    if path_obj.is_dir():
        try:
            result = subprocess.run(
                ['find', str(path_obj), '-maxdepth', '2', '-not', '-path', '*/\\.*'],
                capture_output=True,
                text=True
            )
            if result.stderr:
                return f"Error listing directory: {result.stderr}"
            return (
                f"Here's the files and directories up to 2 levels deep in {path_obj}, excluding hidden items:\n"
                + result.stdout
            )
        except Exception as e:
            raise ValueError(f"Failed to list directory: {e}")

    content = read_file(path_obj)
    return format_output(content, str(path_obj))

def str_replace(path_obj: Path, old_str: str, new_str: str) -> str:
    """Replace old_str with new_str in the file."""
    content = read_file(path_obj)

    # Check if old_str exists in the file
    if old_str not in content:
        return f"Error: The string to replace was not found in {path_obj}. Make sure you're using the exact string including whitespace and indentation."

    # Count occurrences
    count = content.count(old_str)
    if count > 1:
        return f"Error: Found {count} occurrences of the string in {path_obj}. The string must be unique. Add more context to make it unique."

    # Perform the replacement
    new_content = content.replace(old_str, new_str, 1)
    write_file(path_obj, new_content)

    return f"Successfully replaced string in {path_obj}. The file has been updated."

def insert_at_line(path_obj: Path, new_str: str, line_num: int) -> str:
    """Insert new_str at the specified line number."""
    content = read_file(path_obj)
    lines = content.split('\n')

    # Adjust for 1-indexed line numbers
    insert_idx = line_num - 1
    if insert_idx < 0:
        insert_idx = 0
    if insert_idx > len(lines):
        insert_idx = len(lines)

    # Insert the new content
    new_lines = new_str.split('\n')
    lines[insert_idx:insert_idx] = new_lines

    new_content = '\n'.join(lines)
    write_file(path_obj, new_content)

    return f"Successfully inserted content at line {line_num} in {path_obj}."

def tool_function(command: str, path: str, file_text: str = None,
                  old_str: str = None, new_str: str = None,
                  insert_line: int = None) -> str:
    """
    Main tool function that handles:
      - 'view'       : View the entire file or directory listing
      - 'create'     : Create a new file with the given file_text
      - 'edit'       : Overwrite an existing file with file_text
      - 'str_replace': Replace old_str with new_str in the file
      - 'insert'     : Insert new_str at insert_line
    """
    try:
        path_obj = validate_path(path, command)

        if command == "view":
            return view_path(path_obj)

        elif command == "create":
            if file_text is None:
                raise ValueError(
                    "Missing required `file_text` for 'create' command. "
                    "You MUST include the file_text parameter. Example: "
                    "editor(command='create', path='/path/to/file.py', file_text='# your code here\\ndef foo():\\n    pass')"
                )
            write_file(path_obj, file_text)
            return f"File created successfully at: {path}"

        elif command == "edit":
            if file_text is None:
                raise ValueError("Missing required `file_text` for 'edit' command.")
            write_file(path_obj, file_text)
            return f"File at {path} has been overwritten with new content."

        elif command == "str_replace":
            if old_str is None:
                raise ValueError("Missing required `old_str` for 'str_replace' command.")
            if new_str is None:
                raise ValueError("Missing required `new_str` for 'str_replace' command.")
            return str_replace(path_obj, old_str, new_str)

        elif command == "insert":
            if new_str is None:
                raise ValueError("Missing required `new_str` for 'insert' command.")
            if insert_line is None:
                raise ValueError("Missing required `insert_line` for 'insert' command.")
            return insert_at_line(path_obj, new_str, insert_line)

        else:
            raise ValueError(f"Unknown command: {command}")

    except Exception as e:
        return f"Error: {str(e)}"

if __name__ == "__main__":
    # Example usage
    result = tool_function("view", "./cyber_agent.py")
    print(result)
