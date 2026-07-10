// ClientHello.cj — 自动翻译
// 源: org.bouncycastle.tls.ClientHello
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::io::TeeInputStream
use std::collection
use std::io

class ClientHello {

    public func getBindersSize(): Int64 {
    return bindersSize
    }

    public func getCipherSuites(): Array<Int64> {
    return cipherSuites
    }

    public func getClientVersion(): ProtocolVersion {
    return version
    }

    public func getCookie(): Array<Int8> {
    return cookie
    }

    public func getExtensions(): Hashtable {
    return extensions
    }

    public func getRandom(): Array<Int8> {
    return random
    }

    public func getSessionID(): Array<Int8> {
    return sessionID
    }

    public func getVersion(): ProtocolVersion {
    return version
    }

    public func encode(context: TlsContext, output: OutputStream) {
    if (bindersSize < 0)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    TlsUtils.writeVersion(version, output)
    output.write(random)
    TlsUtils.writeOpaque8(sessionID, output)
    if (null != cookie)        {
            TlsUtils.writeOpaque8(cookie, output) {
    }
    TlsUtils.writeUint16ArrayWithUint16Length(cipherSuites, output)
    TlsUtils.writeUint8ArrayWithUint8Length(new short[]{ CompressionMethod._null }
    , output)
    TlsProtocol.writeExtensions(output, extensions, bindersSize)
    }

    static public func parse(messageInput: ByteArrayInputStream, dtlsOutput: OutputStream): ClientHello {
    try        {
            return implParse(messageInput, dtlsOutput);
        }
    catch (TlsFatalAlert e)        {
            throw e;
        }
    catch (IOException e)        {
            throw new TlsFatalAlert(AlertDescription.decode_error, e);
        }
    }

    static public func implParse(messageInput: ByteArrayInputStream, dtlsOutput: OutputStream): ClientHello {
    let input: InputStream = messageInput
    if (null != dtlsOutput)        {
            input = new TeeInputStream(input, dtlsOutput) {
    }
    let clientVersion: ProtocolVersion = TlsUtils.readVersion(input)
    let random: Array<Int8> = TlsUtils.readFully(32, input)
    let sessionID: Array<Int8> = TlsUtils.readOpaque8(input, 0, 32)
    var cookie: Array<Int8>? = null
    if (null != dtlsOutput)        {
            /*
             * RFC 6347 This specification increases the cookie size limit to 255 bytes for greater
             * future flexibility. The limit remains 32 for previous versions of DTLS.
             */
            int maxCookieLength = ProtocolVersion.DTLSv12.isEqualOrEarlierVersionOf(clientVersion) ? 255 : 32;

            cookie = TlsUtils.readOpaque8(messageInput, 0, maxCookieLength) {
    }
    let cipher_suites_length: Int64 = TlsUtils.readUint16(input)
    if (cipher_suites_length < 2 || (cipher_suites_length & 1) != 0            || messageInput.available() < cipher_suites_length)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    // * NOTE: "If the session_id field is not empty (implying a session resumption request) this
         * vector must include at least the cipher_suite from that session."
    // int[] cipherSuites = TlsUtils.readUint16Array(cipher_suites_length / 2, input);
    let compressionMethods: Array<Int16> = TlsUtils.readUint8ArrayWithUint8Length(input, 1)
    if (!Arrays.contains(compressionMethods, CompressionMethod._null))        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure) {
    }
    // * NOTE: Can't use TlsProtocol.readExtensions directly because TeeInputStream a) won't have
         * 'available()' method in the FIPS provider, b) isn't a ByteArrayInputStream.
    // Hashtable extensions = null;
    if (messageInput.available() > 0)        {
            byte[] extBytes = TlsUtils.readOpaque16(input);

            TlsProtocol.assertEmpty(messageInput);

            extensions = TlsProtocol.readExtensionsDataClientHello(extBytes) {
    }
    return ClientHello(clientVersion, random, sessionID, cookie, cipherSuites, extensions, -1)
    }

}