def ec_private_key(der):
    """The 32-byte private key of a DER-encoded ECPrivateKey (RFC 5915)."""
    def tlv(buf, tag):
        if len(buf) < 2 or buf[0] != tag:
            raise ValueError("not an EC private key in DER format")
        n, pos = buf[1], 2
        if n & 0x80:
            pos += n & 0x7f
            n = int.from_bytes(buf[2:pos], "big")
        if pos + n > len(buf):
            raise ValueError("truncated EC private key")
        return buf[pos:pos + n], buf[pos + n:]
    seq, _ = tlv(der, 0x30)
    version, rest = tlv(seq, 0x02)
    key, _ = tlv(rest, 0x04)
    if version != b"\x01" or not 0 < len(key) <= 32:
        raise ValueError("not a P-256 private key")
    return key.rjust(32, b"\0")

def pk_to_c_array(name, pk_der):
    hex_bytes = ["0x%02x" % b for b in ec_private_key(pk_der)]
    return "const uint8_t " + name + "[32] = {" + ", ".join(hex_bytes) + "};"

def cert_to_c_array(name, der):
    defname = name.upper() + "_LEN"
    hex_str = der.hex()
    hex_bytes = ["0x" + hex_str[i:i + 2] for i in range(0, len(hex_str), 2)]

    define = "#define " + defname + " " + str(len(der))
    array = "const uint8_t " + name + "[" + defname + "] = {" + ", ".join(hex_bytes) + "};"
    return define + "\n" + array

with open("attestation.der", "rb") as f:
    print(cert_to_c_array("attestation_der", f.read()))

with open("attestation_key.der", "rb") as f:
    print(pk_to_c_array("attestation_key", f.read()))
