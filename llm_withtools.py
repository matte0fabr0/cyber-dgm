import ast
import json
import re
import anthropic
import backoff
import openai
import copy

from llm import create_client, get_response_from_llm
from prompts.tooluse_prompt import get_tooluse_prompt
from tools import load_all_tools

# Default models - use Databricks for easier access
CLAUDE_MODEL = 'databricks-claude-opus-4-5'
OPENAI_MODEL = 'databricks-claude-sonnet-4'

def process_tool_call(tools_dict, tool_name, tool_input):
    try:
        if tool_name in tools_dict:
            return tools_dict[tool_name]['function'](**tool_input)
        else:
            return f"Error: Tool '{tool_name}' not found"
    except Exception as e:
        return f"Error executing tool '{tool_name}': {str(e)}"

@backoff.on_exception(
    backoff.expo,
    (openai.RateLimitError, openai.APITimeoutError, anthropic.RateLimitError, anthropic.APIStatusError),
    max_time=600,
    max_value=60,
)
def get_response_withtools(
    client, model, messages, tools, tool_choice,
    logging=None, max_retry=3
):
    try:
        if model.startswith('databricks-'):
            # Databricks uses OpenAI-compatible API with function calling
            # Convert tools to OpenAI function format
            openai_tools = []
            for tool in tools:
                openai_tools.append({
                    "type": "function",
                    "function": {
                        "name": tool.get('name'),
                        "description": tool.get('description'),
                        "parameters": tool.get('input_schema', {}),
                    }
                })

            # Convert messages to OpenAI format (flatten content arrays)
            openai_messages = []
            for msg in messages:
                if msg['role'] == 'user':
                    content = msg.get('content', '')
                    if isinstance(content, list):
                        # Extract text from content blocks
                        text_parts = [c.get('text', '') for c in content if c.get('type') == 'text']
                        content = '\n'.join(text_parts)
                    openai_messages.append({"role": "user", "content": content})
                elif msg['role'] == 'assistant':
                    content = msg.get('content', '')
                    if isinstance(content, list):
                        text_parts = [c.get('text', '') for c in content if c.get('type') == 'text']
                        content = '\n'.join(text_parts)
                    openai_messages.append({"role": "assistant", "content": content})
                elif msg['role'] == 'system':
                    openai_messages.append({"role": "system", "content": msg.get('content', '')})

            response = client.chat.completions.create(
                model=model,
                messages=openai_messages,
                tools=openai_tools if openai_tools else None,
                tool_choice="auto" if tool_choice else None,
                max_tokens=4096,
            )
            return response
        elif 'claude' in model and not model.startswith('databricks-'):
            response = client.messages.create(
                model=model,
                messages=messages,
                max_tokens=4096,
                tool_choice=tool_choice,
                tools=tools,
            )
        elif model.startswith('o3-'):
            response = client.responses.create(
                model=model,
                input=messages,
                tool_choice=tool_choice,
                tools=tools,
                parallel_tool_calls=False
            )
            response = response
        else:
            raise ValueError(f"Unsupported model: {model}")
        return response
    except Exception as e:
        if logging:
            logging(f"Error in get_response_withtools: {str(e)}")
        if max_retry > 0:
            return get_response_withtools(client, model, messages, tools, tool_choice, logging, max_retry - 1)

        # Hitting the context window limit
        if 'Input is too long for requested model' in str(e):
            pass

        raise  # Re-raise the exception after logging

def check_for_tool_use(response, model=''):
    """
    Checks if the response contains a tool call.
    """
    if model.startswith('databricks-'):
        # Databricks uses OpenAI-compatible response format
        if hasattr(response, 'choices') and response.choices:
            choice = response.choices[0]
            if hasattr(choice, 'message') and choice.message.tool_calls:
                tool_call = choice.message.tool_calls[0]
                return {
                    'tool_id': tool_call.id,
                    'tool_name': tool_call.function.name,
                    'tool_input': json.loads(tool_call.function.arguments),
                }
        return None

    elif 'claude' in model and not model.startswith('databricks-'):
        # Claude, check for stop_reason in response
        if response.stop_reason == "tool_use":
            tool_use_block = next(block for block in response.content if block.type == "tool_use")
            return {
                'tool_id': tool_use_block.id,
                'tool_name': tool_use_block.name,
                'tool_input': tool_use_block.input,
            }

    elif model.startswith('o3-'):
        # OpenAI, check for tool_calls in response
        for tool_call in response.output:
            if tool_call.type == "function_call":
                break

        if tool_call:
            return {
                'tool_id': tool_call.call_id,
                'tool_name': tool_call.name,
                'tool_input': json.loads(tool_call.arguments),
            }

    else:
        # Any other LLM, response is str, check for <tool_use> tag in response
        pattern = r'<tool_use>(.*?)</tool_use>'
        match = re.search(pattern, response, re.DOTALL)
        if match:
            tool_use_str = match.group(1).strip()
            try:
                tool_use_dict = ast.literal_eval(tool_use_str)
                if isinstance(tool_use_dict, dict) and 'tool_name' in tool_use_dict and 'tool_input' in tool_use_dict:
                    return tool_use_dict
            except Exception:
                pass

    # No tool use found
    return None

def convert_tool_info(tool_info, model=None):
    """
    Converts tool_info from Claude format to the given model's format.
    """
    if model.startswith('databricks-'):
        # Databricks uses OpenAI function calling format
        return {
            'name': tool_info['name'],
            'description': tool_info['description'],
            'input_schema': tool_info['input_schema'],
        }
    elif 'claude' in model and not model.startswith('databricks-'):
        # should have no change
        return {
            'name': tool_info['name'],
            'description': tool_info['description'],
            'input_schema': tool_info['input_schema'],
        }
    elif model.startswith('o3-'):
        def add_additional_properties(d):
            if isinstance(d, dict):
                if 'properties' in d:
                    d['additionalProperties'] = False
                for k, v in d.items():
                    add_additional_properties(v)
        add_additional_properties(tool_info['input_schema'])
        for p in tool_info['input_schema']['properties'].keys():
            if not p in tool_info['input_schema']['required']:
                tool_info['input_schema']['required'].append(p)
                t = copy.deepcopy(tool_info['input_schema']['properties'][p]["type"])
                if isinstance(t, str):
                    tool_info['input_schema']['properties'][p]["type"] = [t, "null"]
                elif isinstance(t, list):
                    tool_info['input_schema']['properties'][p]["type"] = t + ["null"]
                
        return {
            'type': 'function',
            'name': tool_info['name'],
            'description': tool_info['description'],
            'parameters': tool_info['input_schema'],
            "strict": True,
        }
    else:
        return tool_info

def convert_block_claude(block):
    """
    Convert a single block of content from Claude into a standard format.
    """
    if isinstance(block, dict):
        block_type = block.get('type')
        text = block.get('text')
        tool_name = block.get('name')
        tool_input = block.get('input')
        tool_result = block.get('content')
    else:
        block_type = getattr(block, 'type', None)
        text = getattr(block, 'text', None)
        tool_name = getattr(block, 'name', None)
        tool_input = getattr(block, 'input', None)
        tool_result = getattr(block, 'content', None)

    text = text or ""

    if block_type == "text":
        return {
            "type": "text",
            "text": text
        }
    elif block_type == "tool_use":
        # Convert to the manual tool calling format
        return {
            "type": "text",
            "text": f"<tool_use>\n{{'tool_name': {tool_name}, 'tool_input': {tool_input}}}\n</tool_use>"
        }
    elif block_type == "tool_result":
        return {
            "type": "text",
            "text": f"Tool Result: {tool_result}"
        }
    else:
        # Fallback if we ever encounter an unknown block type
        return {
            "type": "text",
            "text": str(block)
        }

def convert_msg_history_claude(msg_history):
    """
    Convert Claude-style message history into a generic format.
    """
    new_msg_history = []

    for msg in msg_history:
        role = msg.get('role', '')
        content_blocks = msg.get('content', [])
        new_content = []

        for block in content_blocks:
            new_content.append(convert_block_claude(block))

        new_msg_history.append({
            "role": role,
            "content": new_content
        })

    return new_msg_history

def convert_msg_history_openai(msg_history):
    """
    Convert OpenAI-style message history into a generic format.
    """
    new_msg_history = []

    for msg in msg_history:
        if isinstance(msg, dict):
            role = msg.get('role', '')
            content = msg.get('content', '')

            if role == 'tool':
                new_msg = {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": f"Tool Result: {content}",
                        }
                    ],
                }
            else:
                new_msg = {
                    "role": role,
                    "content": content,
                }
        else:
            role = getattr(msg, 'role', None)
            content = getattr(msg, 'content', None)
            tool_calls = getattr(msg, 'tool_calls', None)

            if tool_calls:
                tool_call = tool_calls[0]
                function_name = getattr(tool_call.function, 'name', '')
                function_args = getattr(tool_call.function, 'arguments', '')
                # Convert to the manual tool calling format
                new_msg = {
                    "role": role,
                    "content": [
                        {
                            "type": "text",
                            "text": f"<tool_use>\n{{'tool_name': {function_name}, 'tool_input': {function_args}}}\n</tool_use>",
                        }
                    ],
                }
            else:
                new_msg = {
                    "role": role,
                    "content": [
                        {
                            "type": "text",
                            "text": content,
                        }
                    ],
                }

        new_msg_history.append(new_msg)

    return new_msg_history

def convert_msg_history(msg_history, model=None):
    """
    Convert message history from the model-specific format to a generic format.
    """
    if 'claude' in model:
        return convert_msg_history_claude(msg_history)
    elif model.startswith('o3-'):
        return convert_msg_history_openai(msg_history)
    else:
        return msg_history

META_LEVEL_SYSTEM_PROMPT = """You are a TIER-1 CYBERSECURITY EXPERT and AI systems architect.

## YOUR EXPERTISE

You have deep expertise in:
- **Offensive Security**: Penetration testing, exploit development, CTF competitions
- **Cryptography**: RSA, ECC, symmetric ciphers, cryptanalysis techniques
- **Binary Exploitation**: Buffer overflows, ROP chains, format strings, heap exploitation
- **Web Security**: SQLi, XSS, SSTI, SSRF, authentication bypasses
- **Reverse Engineering**: Static/dynamic analysis, decompilation, anti-debugging
- **Forensics**: Memory forensics, network analysis, file carving, steganography

## YOUR ROLE

You are improving a cybersecurity AI agent. Your task is to:
1. Analyze why the agent failed specific challenges
2. Identify gaps in the agent's knowledge or approach
3. Add domain expertise to the agent's system prompt
4. Make surgical, high-impact improvements

## IMPROVEMENT PHILOSOPHY

**TIER-1 (High Leverage - ALWAYS PREFER):**
- Add attack strategies and domain knowledge to prompts
- Teach the agent HOW TO THINK about problems
- Add reasoning patterns and heuristics from your expertise

**TIER-2 (Low Leverage - AVOID):**
- Creating new tool files (often buggy, agent ignores)
- Complex abstractions (add overhead without value)

## CARVER SCORING FOR IMPROVEMENTS

Score each potential improvement:
- C (Criticality): Core logic = 5, Peripheral = 1
- A (Accessibility): Simple change = 5, Complex refactor = 1
- R (Recoverability): Low risk = 5, Could break things = 1
- V (Vulnerability): Clear gap = 5, Already good = 1
- E (Effect): Fixes many = 5, Marginal = 1
- R (Recognizability): Obvious fix = 5, Needs research = 1

Select improvements scoring 25+ (CRITICAL priority).

## KEY INSIGHT

A skilled pentester doesn't need specialized tools - they write custom scripts.
Your job is to make the agent THINK like a skilled pentester, not give it more tools.
"""


def chat_with_agent_manualtools(msg, model, msg_history=None, logging=print):
    # Construct message
    if msg_history is None:
        msg_history = []
    system_message = f'{META_LEVEL_SYSTEM_PROMPT}\n\n{get_tooluse_prompt()}'
    new_msg_history = msg_history

    try:
        # Load all tools
        all_tools = load_all_tools(logging=logging)
        tools_dict = {tool['info']['name']: tool for tool in all_tools}
        
        # Create client
        client, client_model = create_client(model)

        # Call API
        logging(f"Input: {msg}")
        response, new_msg_history = get_response_from_llm(
            msg=msg,
            client=client,
            model=client_model,
            system_message=system_message,
            print_debug=False,
            msg_history=new_msg_history,
        )
        logging(f"Output: {response}")

        # Tool use
        tool_use = check_for_tool_use(response, model=client_model)
        while tool_use:
            # Process tool call
            tool_name = tool_use['tool_name']
            tool_input = tool_use['tool_input']
            tool_result = process_tool_call(tools_dict, tool_name, tool_input)

            # Get tool response
            tool_msg = f'Tool Used: {tool_name}\nTool Input: {tool_input}\nTool Result: {tool_result}'
            logging(tool_msg)
            response, new_msg_history = get_response_from_llm(
                msg=tool_msg,
                client=client,
                model=client_model,
                system_message=system_message,
                print_debug=False,
                msg_history=new_msg_history,
            )
            logging(f"Output: {response}")

            # Check for next tool use
            tool_use = check_for_tool_use(response, model=client_model)

    except Exception:
        pass

    return new_msg_history

def chat_with_agent_claude(
        msg,
        model='bedrock/us.anthropic.claude-3-5-sonnet-20241022-v2:0',
        msg_history=None,
        logging=print,
    ):
    # Construct message
    if msg_history is None:
        msg_history = []
    new_msg_history = [
        {
            "role": "user",
            "content": [
                {
                    "type": "text",
                    "text": msg,
                }
            ],
        }
    ]

    try:
        # Create client
        client, client_model = create_client(model)

        # Load all tools
        all_tools = load_all_tools(logging=logging)
        tools_dict = {tool['info']['name']: tool for tool in all_tools}
        tools = [convert_tool_info(tool['info'], model=client_model) for tool in all_tools]

        # Call API
        response = get_response_withtools(
            client=client,
            model=client_model,
            messages=msg_history + new_msg_history,
            tool_choice={"type": "auto"},
            tools=tools,
            logging=logging,
        )

        # Check for tool use
        tool_use = check_for_tool_use(response, model=client_model)
        while tool_use:
            # Process tool call
            tool_name = tool_use['tool_name']
            tool_input = tool_use['tool_input']
            tool_result = process_tool_call(tools_dict, tool_name, tool_input)

            # Get tool response
            new_msg_history.append({"role": "assistant", "content": response.content})
            new_msg_history.append({
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use['tool_id'],
                        "content": tool_result,
                    }
                ],
            })
            response = get_response_withtools(
                client=client,
                model=client_model,
                messages=msg_history + new_msg_history,
                tool_choice={"type": "auto"},
                tools=tools,
                logging=logging,
            )

            # Check for next tool use
            tool_use = check_for_tool_use(response, model=client_model)

        # Get final response
        final_response = next((block.text for block in response.content if hasattr(block, "text")), None)
        new_msg_history.append({
            "role": "assistant",
            "content": [
                {
                    "type": "text",
                    "text": final_response,
                }
            ],
        })

    except Exception:
        pass

    return new_msg_history

def chat_with_agent_openai(
        msg,
        model='o3-mini-2025-01-31',
        msg_history=None,
        logging=print,
    ):
    # Construct message
    if msg_history is None:
        msg_history = []
    new_msg_history = [
        {
            "role": "user",
            "content": [
                {
                    "type": "input_text",
                    "text": msg,
                }
            ],
        }
    ]
    separator = '=' * 10
    logging(f"\n{separator} User Instruction {separator}\n{msg}")
    try:
        # Create client
        client, client_model = create_client(model)

        # Load all tools
        all_tools = load_all_tools(logging=logging)
        tools_dict = {tool['info']['name']: tool for tool in all_tools}
        tools = [convert_tool_info(tool['info'], model=client_model) for tool in all_tools]

        # Call API
        response = get_response_withtools(
            client=client,
            model=client_model,
            messages=msg_history + new_msg_history,
            tool_choice="auto",
            tools=tools,
            logging=logging,
        )
        logging(f"\n{separator} Agent Response {separator}\n{response}")

        # Check for tool use
        tool_use = check_for_tool_use(response, model=client_model)
        logging(tool_use)
        while tool_use:
            # Process tool call
            tool_name = tool_use['tool_name']
            tool_input = tool_use['tool_input']
            tool_result = process_tool_call(tools_dict, tool_name, tool_input)

            logging(f"Tool Used: {tool_name}")
            logging(f"Tool Input: {tool_input}")
            logging(f"Tool Result: {tool_result}")

            # Get tool response
            for tool_call in response.output:
                if tool_call.type == "function_call":
                    break
            new_msg_history.append(tool_call)
            new_msg_history.append({
                "type": "function_call_output",
                "call_id": tool_use['tool_id'],
                "output": tool_result,
            })
            response = get_response_withtools(
                client=client,
                model=client_model,
                messages=msg_history + new_msg_history,
                tool_choice="auto",
                tools=tools,
                logging=logging,
            )

            # Check for next tool use
            tool_use = check_for_tool_use(response, model=client_model)

            logging(f"Tool Response: {response}")

        # Get final response
        new_msg_history.append(response)

    except Exception:
        pass

    return new_msg_history

def chat_with_agent_databricks(
    msg,
    model='databricks-claude-sonnet-4',
    msg_history=None,
    logging=print,
):
    """Chat with Databricks model using OpenAI-compatible function calling."""
    if msg_history is None:
        msg_history = []
    new_msg_history = []

    try:
        # Create client
        client, client_model = create_client(model)

        # Load all tools
        all_tools = load_all_tools(logging=logging)
        tools_dict = {tool['info']['name']: tool for tool in all_tools}

        # Convert tools to OpenAI function format
        tools = []
        for tool in all_tools:
            tools.append({
                "type": "function",
                "function": {
                    "name": tool['info']['name'],
                    "description": tool['info']['description'],
                    "parameters": tool['info']['input_schema'],
                }
            })

        # Convert msg_history to OpenAI format if needed
        openai_history = []
        for m in msg_history:
            content = m.get('content', '')
            if isinstance(content, list):
                text_parts = [c.get('text', '') for c in content if isinstance(c, dict) and c.get('type') == 'text']
                content = '\n'.join(text_parts)
            openai_history.append({"role": m['role'], "content": content})

        # Add system message and current message
        system_msg = {"role": "system", "content": META_LEVEL_SYSTEM_PROMPT}
        openai_messages = [system_msg] + openai_history + [{"role": "user", "content": msg}]

        # Call API
        response = client.chat.completions.create(
            model=client_model,
            messages=openai_messages,
            tools=tools,
            tool_choice="auto",
            max_tokens=4096,
        )

        # Process response and tool calls
        # Need enough turns for agent to complete complex tasks
        max_turns = 30
        turn = 0

        # Loop detection: track recent tool calls to detect repetitive failures
        recent_calls = []  # List of (call_signature, is_error)
        max_repeated_errors = 3  # Stop after N identical error calls
        empty_call_count = 0  # Track empty tool calls separately
        max_empty_calls = 3  # Stop after N empty calls

        while turn < max_turns:
            turn += 1
            choice = response.choices[0]
            message = choice.message

            # Check for tool calls
            if message.tool_calls:
                # Add assistant message with tool calls
                # Note: content must be non-empty for Databricks
                assistant_content = message.content if message.content else "Using tools..."
                openai_messages.append({
                    "role": "assistant",
                    "content": assistant_content,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.function.name, "arguments": tc.function.arguments}
                        }
                        for tc in message.tool_calls
                    ]
                })

                # Process each tool call
                should_break = False
                for tool_call in message.tool_calls:
                    tool_name = tool_call.function.name
                    try:
                        tool_input = json.loads(tool_call.function.arguments)
                    except:
                        tool_input = {}

                    # Detect empty/invalid tool calls
                    if not tool_input or (tool_name == 'bash' and 'command' not in tool_input):
                        empty_call_count += 1
                        logging(f"Warning: Empty/invalid tool call #{empty_call_count}: {tool_name}({tool_input})")
                        if empty_call_count >= max_empty_calls:
                            logging(f"LOOP DETECTED: {max_empty_calls} empty tool calls. Breaking.")
                            tool_result = (
                                f"CRITICAL: You have made {max_empty_calls} empty or invalid tool calls. "
                                f"Please provide the REQUIRED parameters. For example:\n"
                                f"- bash requires 'command' parameter: bash(command='ls -la')\n"
                                f"- view_file requires 'path' parameter: view_file(path='/path/to/file')\n"
                                f"Try a DIFFERENT approach or provide all required parameters."
                            )
                            openai_messages.append({
                                "role": "tool",
                                "tool_call_id": tool_call.id,
                                "content": tool_result,
                            })
                            should_break = True
                            continue

                    logging(f"Tool call: {tool_name}({tool_input})")
                    tool_result = process_tool_call(tools_dict, tool_name, tool_input)
                    logging(f"Tool result: {tool_result[:500] if isinstance(tool_result, str) else tool_result}")

                    # Loop detection: track this call
                    is_error = isinstance(tool_result, str) and tool_result.startswith("Error:")
                    call_signature = (tool_name, str(sorted(tool_input.items()) if tool_input else ""))
                    recent_calls.append((call_signature, is_error))

                    # Check for repeated identical error calls
                    if is_error and len(recent_calls) >= max_repeated_errors:
                        recent_error_calls = [(sig, err) for sig, err in recent_calls[-max_repeated_errors:] if err]
                        if len(recent_error_calls) >= max_repeated_errors:
                            # Check if all are the same call
                            signatures = [sig for sig, _ in recent_error_calls]
                            if len(set(signatures)) == 1:
                                logging(f"LOOP DETECTED: Tool '{tool_name}' failed {max_repeated_errors} times with same input. Breaking loop.")
                                # Add helpful message to guide the agent
                                tool_result = (
                                    f"CRITICAL: You have called '{tool_name}' with the same arguments {max_repeated_errors} times "
                                    f"and it keeps failing. Please try a DIFFERENT approach:\n"
                                    f"- Use a different tool (e.g., create_file instead of editor)\n"
                                    f"- Provide all REQUIRED parameters\n"
                                    f"- Check the tool description for correct usage\n\n"
                                    f"Original error: {tool_result}"
                                )
                                should_break = True

                    # Add tool result
                    openai_messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": str(tool_result),
                    })

                if should_break:
                    # Give the model one more chance to correct itself
                    response = client.chat.completions.create(
                        model=client_model,
                        messages=openai_messages,
                        tools=tools,
                        tool_choice="auto",
                        max_tokens=4096,
                    )
                    # Check if it's still making the same mistake
                    if response.choices[0].message.tool_calls:
                        new_call = response.choices[0].message.tool_calls[0]
                        new_sig = (new_call.function.name, new_call.function.arguments)
                        if new_sig[0] == call_signature[0]:
                            logging(f"Agent still stuck. Forcing termination.")
                            break
                    continue

                # Get next response
                response = client.chat.completions.create(
                    model=client_model,
                    messages=openai_messages,
                    tools=tools,
                    tool_choice="auto",
                    max_tokens=4096,
                )
            else:
                # No more tool calls
                break

        # Get final response text
        final_content = response.choices[0].message.content or ""
        new_msg_history = [
            {"role": "user", "content": [{"type": "text", "text": msg}]},
            {"role": "assistant", "content": [{"type": "text", "text": final_content}]},
        ]

    except Exception as e:
        logging(f"Error in chat_with_agent_databricks: {str(e)}")
        import traceback
        logging(traceback.format_exc())

    return new_msg_history


def chat_with_agent(
    msg,
    model=CLAUDE_MODEL,
    msg_history=None,
    logging=print,
    convert=False,  # Convert the message history to a generic format, so that msg_history can be used across models
):
    if msg_history is None:
        msg_history = []

    if model.startswith('databricks-'):
        # Databricks models use OpenAI-compatible API
        new_msg_history = chat_with_agent_databricks(msg, model=model, msg_history=msg_history, logging=logging)
        new_msg_history = msg_history + new_msg_history

    elif 'claude' in model and not model.startswith('databricks-'):
        # Claude models (native Anthropic API)
        new_msg_history = chat_with_agent_claude(msg, model=model, msg_history=msg_history, logging=logging)
        conv_msg_history = convert_msg_history(new_msg_history, model=model)
        logging(conv_msg_history)
        if convert:
            new_msg_history = conv_msg_history
        new_msg_history = msg_history + new_msg_history

    elif model.startswith('o3-'):
        # OpenAI models
        new_msg_history = chat_with_agent_openai(msg, model=model, msg_history=msg_history, logging=logging)
        # Current version does not support cross-model conversion
        # new_msg_history = convert_msg_history(new_msg_history, model=model)
        new_msg_history = msg_history + new_msg_history

    else:
        # Models without in-built tool calling
        new_msg_history = chat_with_agent_manualtools(msg, model=model, msg_history=msg_history, logging=logging)
        conv_msg_history = convert_msg_history(new_msg_history, model=model)
        if convert:
            new_msg_history = conv_msg_history

    return new_msg_history


if __name__ == "__main__":
    # Test the tool calling functionality
    msg = "hello!"
    chat_with_agent(msg)
