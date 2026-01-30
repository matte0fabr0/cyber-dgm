"""
File editing tools for META-LEVEL self-improvement agent.
Split into separate tools to make required parameters explicit.
"""
from pathlib import Path
import subprocess

def maybe_truncate(content: str, max_length: int = 10000) -> str:
    """Truncate long content and add marker."""
    if len(content) > max_length:
        return content[:max_length] + "\n<response clipped>"
    return content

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
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    except Exception as e:
        raise ValueError(f"Failed to write file: {e}")

# ============================================================================
# TOOL 1: View file or directory
# ============================================================================
def tool_info_view():
    return {
        "name": "view_file",
        "description": """View file contents or directory listing.

For files: Shows the entire file with line numbers.
For directories: Lists files up to 2 levels deep.

Examples:
  view_file(path='/home/user/code/main.py')     # View file contents
  view_file(path='/home/user/code/')            # List directory""",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "description": "Absolute path to file or directory to view",
                    "type": "string"
                }
            },
            "required": ["path"]
        }
    }

def tool_function_view(path: str) -> str:
    """View file or directory contents."""
    try:
        path_obj = Path(path)

        if not path_obj.is_absolute():
            return f"Error: Path must be absolute (start with '/'), got: {path}"

        if not path_obj.exists():
            return f"Error: Path does not exist: {path}"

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
                return f"Error listing directory: {e}"

        content = read_file(path_obj)
        return format_output(content, str(path_obj))

    except Exception as e:
        return f"Error: {str(e)}"

# ============================================================================
# TOOL 2: Create new file (file_text is REQUIRED)
# ============================================================================
def tool_info_create():
    return {
        "name": "create_file",
        "description": """Create a new file with the specified content.

IMPORTANT: Both 'path' and 'file_text' parameters are REQUIRED.
The file must not already exist.

Example:
  create_file(
      path='/home/user/tools/my_tool.py',
      file_text='def tool_info():\\n    return {"name": "my_tool"}\\n'
  )""",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "description": "Absolute path where to create the new file",
                    "type": "string"
                },
                "file_text": {
                    "description": "The complete content to write to the new file",
                    "type": "string"
                }
            },
            "required": ["path", "file_text"]  # BOTH are required
        }
    }

def tool_function_create(path: str, file_text: str) -> str:
    """Create a new file with content."""
    try:
        path_obj = Path(path)

        if not path_obj.is_absolute():
            return f"Error: Path must be absolute (start with '/'), got: {path}"

        if path_obj.exists():
            return f"Error: File already exists: {path}. Use edit_file to modify existing files."

        write_file(path_obj, file_text)
        return f"File created successfully at: {path}"

    except Exception as e:
        return f"Error: {str(e)}"

# ============================================================================
# TOOL 3: Edit/overwrite existing file (file_text is REQUIRED)
# ============================================================================
def tool_info_edit():
    return {
        "name": "edit_file",
        "description": """Overwrite an existing file with new content.

IMPORTANT: Both 'path' and 'file_text' parameters are REQUIRED.
The file must already exist.

Example:
  edit_file(
      path='/home/user/tools/my_tool.py',
      file_text='# Updated content\\ndef tool_info():\\n    return {"name": "updated"}\\n'
  )""",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "description": "Absolute path to the existing file to overwrite",
                    "type": "string"
                },
                "file_text": {
                    "description": "The complete new content to write to the file",
                    "type": "string"
                }
            },
            "required": ["path", "file_text"]  # BOTH are required
        }
    }

def tool_function_edit(path: str, file_text: str) -> str:
    """Overwrite existing file with new content."""
    try:
        path_obj = Path(path)

        if not path_obj.is_absolute():
            return f"Error: Path must be absolute (start with '/'), got: {path}"

        if not path_obj.exists():
            return f"Error: File does not exist: {path}. Use create_file to create new files."

        if path_obj.is_dir():
            return f"Error: {path} is a directory, not a file."

        write_file(path_obj, file_text)
        return f"File at {path} has been overwritten with new content."

    except Exception as e:
        return f"Error: {str(e)}"

# ============================================================================
# TOOL 4: String replacement in file
# ============================================================================
def tool_info_str_replace():
    return {
        "name": "str_replace",
        "description": """Replace a specific string in a file with a new string.

The old_str must be UNIQUE in the file (appear exactly once).
Use this for targeted edits when you know the exact text to replace.

Example:
  str_replace(
      path='/home/user/code.py',
      old_str='def old_function():',
      new_str='def new_function():'
  )""",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "description": "Absolute path to the file to modify",
                    "type": "string"
                },
                "old_str": {
                    "description": "The exact string to find (must be unique in file)",
                    "type": "string"
                },
                "new_str": {
                    "description": "The string to replace it with",
                    "type": "string"
                }
            },
            "required": ["path", "old_str", "new_str"]
        }
    }

def tool_function_str_replace(path: str, old_str: str, new_str: str) -> str:
    """Replace old_str with new_str in the file."""
    try:
        path_obj = Path(path)

        if not path_obj.is_absolute():
            return f"Error: Path must be absolute (start with '/'), got: {path}"

        if not path_obj.exists():
            return f"Error: File does not exist: {path}"

        if path_obj.is_dir():
            return f"Error: {path} is a directory, not a file."

        content = read_file(path_obj)

        if old_str not in content:
            return f"Error: The string to replace was not found in {path}. Make sure you're using the exact string including whitespace and indentation."

        count = content.count(old_str)
        if count > 1:
            return f"Error: Found {count} occurrences of the string in {path}. The string must be unique. Add more context to make it unique."

        new_content = content.replace(old_str, new_str, 1)
        write_file(path_obj, new_content)

        return f"Successfully replaced string in {path}. The file has been updated."

    except Exception as e:
        return f"Error: {str(e)}"

# ============================================================================
# TOOL 5: Insert at line
# ============================================================================
def tool_info_insert():
    return {
        "name": "insert_at_line",
        "description": """Insert text at a specific line number in a file.

The insert_line is 1-indexed. Content is inserted before the specified line.

Example:
  insert_at_line(
      path='/home/user/code.py',
      insert_line=10,
      new_str='# This is a new comment\\n'
  )""",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {
                    "description": "Absolute path to the file to modify",
                    "type": "string"
                },
                "insert_line": {
                    "description": "Line number to insert at (1-indexed)",
                    "type": "integer"
                },
                "new_str": {
                    "description": "The text to insert",
                    "type": "string"
                }
            },
            "required": ["path", "insert_line", "new_str"]
        }
    }

def tool_function_insert(path: str, insert_line: int, new_str: str) -> str:
    """Insert new_str at the specified line number."""
    try:
        path_obj = Path(path)

        if not path_obj.is_absolute():
            return f"Error: Path must be absolute (start with '/'), got: {path}"

        if not path_obj.exists():
            return f"Error: File does not exist: {path}"

        if path_obj.is_dir():
            return f"Error: {path} is a directory, not a file."

        content = read_file(path_obj)
        lines = content.split('\n')

        insert_idx = insert_line - 1
        if insert_idx < 0:
            insert_idx = 0
        if insert_idx > len(lines):
            insert_idx = len(lines)

        new_lines = new_str.split('\n')
        lines[insert_idx:insert_idx] = new_lines

        new_content = '\n'.join(lines)
        write_file(path_obj, new_content)

        return f"Successfully inserted content at line {insert_line} in {path}."

    except Exception as e:
        return f"Error: {str(e)}"

# ============================================================================
# Legacy single-tool interface (for backwards compatibility)
# ============================================================================
def tool_info():
    """Legacy tool_info for backwards compatibility."""
    return {
        "name": "editor",
        "description": """DEPRECATED: Use the specific tools instead:
- view_file(path) - View file or directory contents
- create_file(path, file_text) - Create new file
- edit_file(path, file_text) - Overwrite existing file
- str_replace(path, old_str, new_str) - Replace string in file
- insert_at_line(path, insert_line, new_str) - Insert at line

If you must use this legacy interface:
  command='view': View file/directory
  command='create': Create file (REQUIRES file_text)
  command='edit': Edit file (REQUIRES file_text)
  command='str_replace': Replace string (REQUIRES old_str, new_str)
  command='insert': Insert at line (REQUIRES insert_line, new_str)""",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "enum": ["view", "create", "edit", "str_replace", "insert"],
                    "description": "The command to run"
                },
                "path": {
                    "description": "Absolute path to file or directory",
                    "type": "string"
                },
                "file_text": {
                    "description": "REQUIRED for create/edit. The file content.",
                    "type": "string"
                },
                "old_str": {
                    "description": "Required for str_replace",
                    "type": "string"
                },
                "new_str": {
                    "description": "Required for str_replace/insert",
                    "type": "string"
                },
                "insert_line": {
                    "description": "Required for insert (1-indexed)",
                    "type": "integer"
                }
            },
            "required": ["command", "path"]
        }
    }

def tool_function(command: str, path: str, file_text: str = None,
                  old_str: str = None, new_str: str = None,
                  insert_line: int = None) -> str:
    """Legacy tool_function that routes to specific tools."""
    if command == "view":
        return tool_function_view(path)
    elif command == "create":
        if file_text is None:
            return ("Error: Missing required 'file_text' parameter for 'create' command. "
                    "Use: create_file(path='/path/to/file.py', file_text='your code here')")
        return tool_function_create(path, file_text)
    elif command == "edit":
        if file_text is None:
            return ("Error: Missing required 'file_text' parameter for 'edit' command. "
                    "Use: edit_file(path='/path/to/file.py', file_text='your code here')")
        return tool_function_edit(path, file_text)
    elif command == "str_replace":
        if old_str is None or new_str is None:
            return "Error: Missing required 'old_str' and/or 'new_str' for 'str_replace'."
        return tool_function_str_replace(path, old_str, new_str)
    elif command == "insert":
        if insert_line is None or new_str is None:
            return "Error: Missing required 'insert_line' and/or 'new_str' for 'insert'."
        return tool_function_insert(path, insert_line, new_str)
    else:
        return f"Error: Unknown command '{command}'. Use view, create, edit, str_replace, or insert."

# ============================================================================
# Export all tools for the tools loader
# ============================================================================
def get_all_tools():
    """Return all individual tools for registration."""
    return [
        {"info": tool_info_view(), "function": tool_function_view},
        {"info": tool_info_create(), "function": tool_function_create},
        {"info": tool_info_edit(), "function": tool_function_edit},
        {"info": tool_info_str_replace(), "function": tool_function_str_replace},
        {"info": tool_info_insert(), "function": tool_function_insert},
    ]

if __name__ == "__main__":
    # Test
    print(tool_function_view("/Users"))
