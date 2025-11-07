import os
import subprocess
import pandas as pd
from collections import defaultdict
import warnings

# Suppress the UserWarning from tshark about legacy formats
warnings.filterwarnings("ignore", category=UserWarning, module='pandas')

def pcap_to_biflow_features(pcap_file, label):
    """
    Extracts biflow features from a pcap file using tshark.
    """
    print(f"Processing {pcap_file} for label: {label}...")

    # Command to run tshark and extract specific fields
    command = [
        "tshark", "-r", pcap_file, "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "frame.len",
        "-E", "header=y", "-E", "separator=,"
    ]

    # Run the tshark command
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stdout, stderr = process.communicate()

    if process.returncode != 0:
        print(f"Error running tshark for {pcap_file}: {stderr}")
        return None

    # Read the tshark output into a pandas DataFrame
    output = stdout
    lines = output.strip().split('\n')
    if len(lines) <= 1:
        print(f"Warning: No parsable packets found in {pcap_file}.")
        return None

    # Use StringIO to handle the CSV data in memory
    from io import StringIO
    df = pd.read_csv(StringIO(output))

    # --- Data Cleaning and Preparation ---
    # ADD THIS LINE: Convert timestamp to a numeric type, coercing errors
    df['frame.time_epoch'] = pd.to_numeric(df['frame.time_epoch'], errors='coerce')

    # Combine TCP and UDP ports into single source/destination columns
    df['prt_src'] = df['tcp.srcport'].fillna(df['udp.srcport']).fillna(0).astype(int)
    # ... (the rest of the script remains the same)

    # --- Data Cleaning and Preparation ---
    # Combine TCP and UDP ports into single source/destination columns
    # Add .fillna(0) to handle non-TCP/UDP packets from the scan
    df['prt_src'] = df['tcp.srcport'].fillna(df['udp.srcport']).fillna(0).astype(int)
    df['prt_dst'] = df['tcp.dstport'].fillna(df['udp.dstport']).fillna(0).astype(int)
    # Rename columns for consistency
    df = df.rename(columns={"frame.time_epoch": "timestamp", "frame.len": "pkt_len"})

    # Keep only the columns we need
    df = df[["timestamp", "ip.src", "ip.dst", "prt_src", "prt_dst", "pkt_len"]]

    # --- Biflow Creation and Feature Calculation ---
    biflows = defaultdict(list)
    for _, row in df.iterrows():
        # Create a sorted key to group packets from both directions of a conversation
        key = tuple(sorted(((row['ip.src'], row['prt_src']), (row['ip.dst'], row['prt_dst']))))
        biflows[key].append(row)

    features_list = []
    for key, packets in biflows.items():
        packets_df = pd.DataFrame(packets)

        duration = packets_df['timestamp'].max() - packets_df['timestamp'].min()

        # These are the features your train_flow_model.py will use
        features = {
            "ip_src": key[0][0],
            "prt_src": key[0][1],
            "ip_dst": key[1][0],
            "prt_dst": key[1][1],
            "pkt_count": len(packets_df),
            "byte_count": packets_df['pkt_len'].sum(),
            "duration": duration,
            # Add a few more potentially useful features
            "avg_pkt_len": packets_df['pkt_len'].mean(),
            "pkt_rate": len(packets_df) / (duration + 1e-6), # Add epsilon to avoid zero division
            "byte_rate": packets_df['pkt_len'].sum() / (duration + 1e-6),
        }
        features_list.append(features)

    if not features_list:
        print(f"Warning: Could not generate any biflows from {pcap_file}.")
        return None

    return pd.DataFrame(features_list)


if __name__ == "__main__":
    PCAP_DIR = "pcap_files"
    OUTPUT_DIR = "dataset/biflow_features"

    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
        print(f"Created output directory: {OUTPUT_DIR}")

    if not os.path.exists(PCAP_DIR):
        print(f"[ERROR] The directory '{PCAP_DIR}' was not found. Please create it and add your .pcap files.")
        exit()

    for pcap_file in os.listdir(PCAP_DIR):
        if pcap_file.endswith((".pcap", ".pcapng")):
            # The label is derived from the filename (e.g., "normal.pcap" -> "normal")
            label = os.path.splitext(pcap_file)[0]
            full_pcap_path = os.path.join(PCAP_DIR, pcap_file)

            features_df = pcap_to_biflow_features(full_pcap_path, label)

            if features_df is not None:
                # The output filename matches the format required by the training script
                output_csv = os.path.join(OUTPUT_DIR, f"biflow_{label}.csv")
                features_df.to_csv(output_csv, index=False)
                print(f"✅ Successfully saved features to {output_csv}\n")