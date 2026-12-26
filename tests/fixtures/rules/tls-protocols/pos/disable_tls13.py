import ssl

ctx = ssl.create_default_context()
ctx.options |= ssl.OP_NO_TLSv1_3
