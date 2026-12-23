"""Check full absorption and squeezing across SHA3/SHAKE rate boundaries."""
import hashlib
import subprocess
import sys
for name, rate, suffix, width in [
    ("sha3_224",144,6,28),("sha3_256",136,6,32),
    ("sha3_384",104,6,48),("sha3_512",72,6,64),
    ("shake_128",168,31,401),("shake_256",136,31,401),
]:
    for size in [0,1,rate-1,rate,rate+1,3*rate+17]:
        data=bytes((i*131+7)&255 for i in range(size))
        h=getattr(hashlib,name)(data)
        expected=h.hexdigest(width) if name.startswith("shake") else h.hexdigest()
        result=subprocess.check_output([*sys.argv[1:],str(rate),str(suffix),str(size),str(width)],text=True).strip()
        assert result==expected,(name,size,result,expected)
print("36 SHA3/SHAKE hashlib comparisons passed")
