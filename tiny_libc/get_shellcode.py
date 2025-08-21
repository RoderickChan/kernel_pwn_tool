from pwn import *

context.arch = "amd64"

assert os.system("./compile.sh") == 0

elf = ELF("./main", checksec=False)
read_start = 0x80480E8
exec_start = elf.start
print(f"read_start: {hex(read_start)} exec_start: {hex(exec_start)}")

d1 = b""
if exec_start-read_start > 8:
    d1 = b"\x48\x8D\x15" + p32(exec_start-read_start+2) + b"\xff\xd2"

s = elf.get_section_by_name("tiny")
data = d1 + s.data()

len_ = len(data)
while not data[len_-1]:
    len_ -= 1
if len_ < len(data):
    len_ += 1
data = data[:len_]

# get shellcode
with open("./shellcode", "wb") as f:
    f.write(data)

print("write shellcode success!")

# debug shellcode
context.terminal = ["tmux", "splitw", "-h"]
io = debug_shellcode(data)

io.interactive()


