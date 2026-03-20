import subprocess

INTERFACE = "2"  # <-- USE NUMBER FROM tshark -D

cmd = [
    "tshark",
    "-i", INTERFACE,
    "-l",
    "-n",
    "-T", "fields",
    "-E", "separator=\t",
    "-e", "frame.time_epoch",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "frame.len"
]

proc = subprocess.Popen(
    cmd,
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    bufsize=1,
    universal_newlines=True,
    encoding="utf-8"
)

print("Listening...")

for line in proc.stdout:
    print("PACKET:", line.strip())