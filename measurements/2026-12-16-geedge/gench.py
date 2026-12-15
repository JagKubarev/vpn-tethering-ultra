import ssl, sys, os
# Настоящий ClientHello (TLS 1.3, ALPN http/1.1) для каждого имени — в файл ch_<имя>.bin.
out = sys.argv[1]
for name in sys.argv[2:]:
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(['http/1.1'])
    inc, outg = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(inc, outg, server_hostname=name)
    try:
        s.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = outg.read()
    open(os.path.join(out, 'ch_%s.bin' % name), 'wb').write(data)
    print(name, len(data), data[:6].hex())
