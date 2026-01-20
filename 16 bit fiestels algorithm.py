import os
import sys
import traceback  # Keep for debugging if needed
import requests

# --- Galois Field Arithmetic --- (Keep As Is)
def gf_multiply(a, b, poly, n):
    result = 0
    for _ in range(n):
        if (b & 1) == 1:
            result ^= a
        msb_set = (a & (1 << (n - 1))) != 0
        a <<= 1
        if msb_set:
            a ^= poly
        a &= ((1 << n) - 1)
        b >>= 1
    return result

def gf_multiply_8(a, b):
    a &= 0xFF
    b &= 0xFF
    return gf_multiply(a, b, 0x11B, 8)

def gf_multiply_4(a, b):
    a &= 0x0F
    b &= 0x0F
    return gf_multiply(a, b, 0x13, 4)

# --- Feistel Core Logic --- (Keep As Is)
def feistel_round(L, R, key, block_size):
    """Performs one round of the Feistel cipher."""
    if block_size == 16:
        # F function: GF(2^8) multiplication of R (8 bits) and key (8 bits)
        f_result = gf_multiply_8(R, key)
        new_R = L ^ f_result # XOR L (8 bits) with F result (8 bits)
        new_L = R
    elif block_size == 8:
        
        f_result = gf_multiply_8(R, key) & 0x0F # Calculate in GF(2^8), take lower 4 bits
        new_R = L ^ f_result # XOR L (4 bits) with F result (4 bits)
        new_L = R
    else:
        raise ValueError("Unsupported block size")
    return new_L, new_R

def process_block(block_bytes, keys, mode, block_size):
    num_rounds = len(keys)
    if block_size == 16:
        if len(block_bytes) != 2:
            raise ValueError(f"16-bit block requires 2 bytes, got {len(block_bytes)}")
        L = block_bytes[0]
        R = block_bytes[1]
    elif block_size == 8:
        if len(block_bytes) != 1:
            raise ValueError(f"8-bit block requires 1 byte, got {len(block_bytes)}")
        byte_val = block_bytes[0]
        L = (byte_val >> 4) & 0x0F
        R = byte_val & 0x0F
    else:
        raise ValueError("Unsupported block size")

    round_indices = range(num_rounds) if mode == 'e' else range(num_rounds - 1, -1, -1)
    current_L, current_R = L, R
    for i in round_indices:
        round_key_char = keys[i]
        round_key_byte = ord(round_key_char)
        current_L, current_R = feistel_round(current_L, current_R, round_key_byte, block_size)

    final_L, final_R = current_R, current_L

    if block_size == 16:
        processed_bytes = bytes([final_L, final_R])
    elif block_size == 8:
        processed_byte = (final_L << 4) | final_R
        processed_bytes = bytes([processed_byte])
    return processed_bytes

# --- File Processing and Main Logic ---
def process_file(input_filename, output_filename, key_string, mode, block_size):
    """ Processes the input file (encrypt/decrypt) and writes to output file. """
    try:
        keys = list(key_string)
        if not keys:
            raise ValueError("Key string cannot be empty")
        num_rounds = len(keys)
        mode_text = 'Encrypt' if mode == 'e' else 'Decrypt'
        print(f"Processing Mode: {mode_text}, Block Size: {block_size} bits, Rounds: {num_rounds}")

        bytes_per_block = block_size // 8
        if bytes_per_block == 0: bytes_per_block = 1 # For block_size 8

        processed_something = False
        # ALWAYS use binary mode for input AND output
        with open(input_filename, 'rb') as infile, open(output_filename, 'wb') as outfile:
            while True:
                block = infile.read(bytes_per_block)
                if not block:
                    if not processed_something and mode == 'e':
                         print("Warning: Input file is empty.")
                    break # End of file
                processed_something = True

                original_len = len(block) # Store length before padding
                is_padded = False
                # Handle padding ONLY during ENCRYPTION for the last block if necessary
                if mode == 'e' and len(block) < bytes_per_block:
                    padding_len = bytes_per_block - len(block)
                    block += b'\x00' * padding_len
                    is_padded = True
                    # Optional: print padding info only if actually padded
                    if padding_len > 0:
                        print(f"Info: Padding last block with {padding_len} null byte(s).")

                # If decrypting, ciphertext *should* be a multiple of block size.
                # If not, the file might be corrupt.
                if mode == 'd' and len(block) < bytes_per_block:
                    print(
                        f"Warning: Skipping incomplete block ({len(block)}/{bytes_per_block} bytes) during decryption. Possible truncation or file corruption.")
                    continue  # Skip this block instead of raising an error

                # Process the block (encrypt or decrypt)
                processed_block = process_block(block, keys, mode, block_size)

                # *** CORRECTED: Write the raw processed bytes ***
                outfile.write(processed_block)

                # --- REMOVED the problematic reading/printing block that was here ---

        print(f"\nProcessing complete. Output written to {output_filename}")
        # Note about potential padding removal is better handled in main after decryption

    except FileNotFoundError:
        print(f"Error: Input file '{input_filename}' not found.")
        sys.exit(1)
    except Exception as e:
        print(f"An error occurred during file processing: {e}")
        traceback.print_exc() # Keep traceback for detailed errors
        sys.exit(1)

    # --- Main Execution ---
if __name__ == "__main__":
        print("--- Feistel Cipher Tool ---")

        # 1. Get Mode (Encrypt/Decrypt) with Validation
        while True:
            mode_input = input("Encrypt or Decrypt? (enter 'e' or 'd'): ").lower().strip()
            if mode_input in ['e', 'd']:
                mode = mode_input
                break
            else:
                print("Error: Invalid input. Please enter 'e' for encrypt or 'd' for decrypt.")

        # 2. Get Key with Validation
        while True:
            key = input("Enter the encryption/decryption key: ")
            if not key:
                print("Error: Key cannot be empty.")
                continue
            break

        # 3. Get Block Size with Validation
        while True:
            block_size_str = input("Enter the block size (8 or 16): ").strip()
            try:
                block_size = int(block_size_str)
                if block_size in [8, 16]:
                    break
                else:
                    print("Error: Block size must be either 8 or 16.")
            except ValueError:
                print(f"Error: Invalid input '{block_size_str}'. Please enter the number 8 or 16.")

        # --- Define DEFAULT output file names (can be overridden) ---
        # Using .bin extension for binary ciphertext is conventional
        default_ciphertext_filename = "ciphertext.bin"
        default_decrypted_filename = "decrypted.txt"

        input_file = ""
        output_file = ""

        # --- Get INPUT and OUTPUT file paths from user ---
        if mode == 'e':
            print("\n--- Encryption Setup ---")
            # Get SOURCE file for encryption
            while True:
                input_file = input("Enter the path to the PLAINTEXT file to encrypt: ").strip()
                if not input_file:
                    print("Error: Input file path cannot be empty.")
                    continue
                if not os.path.exists(input_file):
                    print(f"Error: Input file '{input_file}' not found.")
                    continue
                if not os.path.isfile(input_file):
                    print(f"Error: Input path '{input_file}' is a directory, not a file.")
                    continue
                break  # Valid source file found

            # Get TARGET file for encryption output
            while True:
                output_file = input(
                    f"Enter the path for the encrypted CIPHERTEXT file (default: {default_ciphertext_filename}): ").strip()
                if not output_file:  # User hit Enter, use default
                    output_file = default_ciphertext_filename
                    print(f"Using default output file: {output_file}")
                    # No need to check existence here, we'll overwrite anyway after confirmation (if needed)
                    break

                # Check if it's a directory
                if os.path.isdir(output_file):
                    print(f"Error: Output path '{output_file}' is an existing directory. Choose a file name.")
                    continue

                # Check if file exists and ask for overwrite confirmation
                if os.path.exists(output_file):
                    overwrite = input(
                        f"Warning: Output file '{output_file}' already exists. Overwrite? (y/n): ").lower().strip()
                    if overwrite == 'y':
                        print("Output file will be overwritten.")
                        break  # Confirmed overwrite, proceed
                    else:
                        print("Please choose a different output file name.")
                        continue  # Ask for output file again (loop continues)
                else:
                    # File doesn't exist, path is okay (not a dir)
                    break  # Proceed with this path

        elif mode == 'd':
            print("\n--- Decryption Setup ---")
            # Get SOURCE file for decryption
            while True:
                input_file = input(
                    f"Enter the path to the CIPHERTEXT file to decrypt (e.g., {default_ciphertext_filename}): ").strip()
                if not input_file:
                    print("Error: Input file path cannot be empty.")
                    continue
                if not os.path.exists(input_file):
                    print(f"Error: Ciphertext file '{input_file}' not found.")
                    continue
                if not os.path.isfile(input_file):
                    print(f"Error: Input path '{input_file}' is a directory, not a file.")
                    continue
                break  # Valid source file found

            # Get TARGET file for decryption output
            while True:
                output_file = input(
                    f"Enter the path for the DECRYPTED file (default: {default_decrypted_filename}): ").strip()
                if not output_file:  # User hit Enter, use default
                    output_file = default_decrypted_filename
                    print(f"Using default output file: {output_file}")
                    break

                # Check if it's a directory
                if os.path.isdir(output_file):
                    print(f"Error: Output path '{output_file}' is an existing directory. Choose a file name.")
                    continue

                # Check if file exists and ask for overwrite confirmation
                if os.path.exists(output_file):
                    overwrite = input(
                        f"Warning: Output file '{output_file}' already exists. Overwrite? (y/n): ").lower().strip()
                    if overwrite == 'y':
                        print("Output file will be overwritten.")
                        break  # Confirmed overwrite, proceed
                    else:
                        print("Please choose a different output file name.")
                        continue  # Ask for output file again
                else:
                    # File doesn't exist, path is okay (not a dir)
                    break  # Proceed with this path

        # --- Safety check ---
        if not input_file or not output_file:
            print("Error setting up input/output files. Exiting.")
            sys.exit(1)

        # --- Display Configuration ---
        print("\n--- Configuration ---")
        print(f"Mode:        {'Encrypt' if mode == 'e' else 'Decrypt'}")
        print(f"Input File:  {input_file}")
        print(f"Output File: {output_file}")
        print(f"Key:         {'*' * len(key)}")
        print(f"Block Size:  {block_size} bits")
        print("--------------------\n")

        # --- Run the encryption/decryption (Call process_file ONCE) ---
        try:
            print("Starting processing...")
            process_file(input_file, output_file, key, mode, block_size)  # Pass the user-specified paths

            # --- Post-processing Actions (Display results) ---
            if mode == 'e':
                print(f"\n✅ Encryption successful!")
                try:
                    file_size = os.path.getsize(output_file)
                    print(f"Ciphertext ({file_size} bytes) written to {output_file}")
                    # Read and show hex preview
                    with open(output_file, 'rb') as f:
                        preview_bytes = f.read(128)  # Read up to 128 bytes for preview
                    print("\n--- Ciphertext (hex preview, up to 128 bytes) ---")
                    print(preview_bytes.hex() + ('...' if file_size > 128 else ''))
                    print("--------------------------------------------------")
                except IOError as e:
                    print(f"Could not read ciphertext file {output_file} for preview: {e}")
                except Exception as e:
                    print(f"Error getting file info/preview: {e}")

            elif mode == 'd':
                print(f"\n✅ Decryption successful!")
                try:
                    # Read the output file to get size and content for hex preview
                    with open(output_file, 'rb') as f:
                        decrypted_bytes = f.read()

                    print(f"Decrypted data ({len(decrypted_bytes)} bytes) written to {output_file}")

                    # Show raw hex preview
                    print("\n--- Raw Decrypted Bytes (hex preview, up to 128 bytes) ---")
                    print(decrypted_bytes[:128].hex() + ('...' if len(decrypted_bytes) > 128 else ''))
                    print("-----------------------------------------------------------")

                    # REMOVED: Text decoding and preview logic
                    # Kept the note about padding
                    print("(Note: If the original file was padded with null bytes during encryption, they may still be present at the end of the decrypted)")


                except IOError as e:

                    print(f"Could not read decrypted file {output_file} for display: {e}")

                except Exception as e:

                    print(f"An error occurred displaying decrypted content: {e}")

                    traceback.print_exc()


        except Exception as e:
            # Catch errors from process_file OR post-processing
            print(f"\n--- ERROR ---")
            print(f"An error occurred: {e}")
            # traceback.print_exc() # Uncomment for full debug trace
            print("Operation failed.")
            sys.exit(1)

        sys.exit(0)  # Exit successfully