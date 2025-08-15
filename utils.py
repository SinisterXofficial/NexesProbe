import os

def print_logo():
    logo = """
     _   _                     _____             _             
    | \ | |                   |  __ \           | |
    |  \| | __ _ _ __ ___  ___| |__) |___  _ __ | |__  _ __ ___
    | . ` |/ _` | '__/ __|/ _ \  _  // _ \| '_ \| '_ \| '__/ __|
    | |\  | (_| | |  \__ \  __/ | \ \ (_) | |_) | |_) | | | (__ 
    |_| \_|\__,_|_|  |___/\___|_|  \_\___/| .__/|_.__/|_|  \___|
                                         | |
                                         |_|
    """
    print(logo)
    print("\n" + "="*60)
    print("  Welcome to NexesProbe - Comprehensive Email Intelligence")
    print("="*60 + "\n")

def print_header(text):
    print("\n" + "="*60)
    print(f"  {text.upper()}")
    print("="*60 + "\n")

def print_section(text):
    print("\n" + "-"*50)
    print(f"  {text}")
    print("-"*50)

def print_info(text):
    print(f"[INFO] {text}")

def print_success(text):
    print(f"[SUCCESS] {text}")

def print_warning(text):
    print(f"[WARNING] {text}")

def print_error(text):
    print(f"[ERROR] {text}")

def clear_screen():
    # For Windows
    if os.name == 'nt':
        _ = os.system('cls')
    # For macOS and Linux
    else:
        _ = os.system('clear')