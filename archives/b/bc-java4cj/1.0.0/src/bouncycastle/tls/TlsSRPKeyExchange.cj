// TlsSRPKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsSRPKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsSRP6Client
use bouncycastle::tls::crypto::TlsSRP6Server
use bouncycastle::tls::crypto::TlsSRPConfig
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::io::TeeInputStream
use std::io
use std::math

class TlsSRPKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.SRP:
        case KeyExchangeAlgorithm.SRP_DSS:
        case KeyExchangeAlgorithm.SRP_RSA:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    if (keyExchange != KeyExchangeAlgorithm.SRP)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    if (keyExchange == KeyExchangeAlgorithm.SRP)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    this.serverCredentials = TlsUtils.requireSignerCredentials(serverCredentials)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    if (keyExchange == KeyExchangeAlgorithm.SRP)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    this.serverCertificate = serverCertificate.getCertificateAt(0)
    }

    public func requiresServerKeyExchange(): Bool {
    return true
    }

    public func generateServerKeyExchange(): Array<Int8> {
    let config: TlsSRPConfig = srpLoginParameters.getConfig()
    this.srpServer = context.getCrypto().createSRP6Server(config, srpLoginParameters.getVerifier())
    let B: BigInt = srpServer.generateServerCredentials()
    let ng: Array<BigInt> = config.getExplicitNG()
    let srpParams: ServerSRPParams = new ServerSRPParams(ng[0], ng[1], srpLoginParameters.getSalt(), B)
    let digestBuffer: DigestInputBuffer = DigestInputBuffer()
    srpParams.encode(digestBuffer)
    if (serverCredentials != null)        {
            TlsUtils.generateServerKeyExchangeSignature(context, serverCredentials, digestBuffer) {
    }
    return digestBuffer.toByteArray()
    }

    public func processServerKeyExchange(input: InputStream) {
    var digestBuffer: DigestInputBuffer? = null
    let teeIn: InputStream = input
    if (keyExchange != KeyExchangeAlgorithm.SRP)        {
            digestBuffer = new DigestInputBuffer();
            teeIn = new TeeInputStream(input, digestBuffer) {
    }
    let srpParams: ServerSRPParams = ServerSRPParams.parse(teeIn)
    if (digestBuffer != null)        {
            TlsUtils.verifyServerKeyExchangeSignature(context, input, serverCertificate, digestBuffer) {
    }
    let config: TlsSRPConfig = TlsSRPConfig()
    config.setExplicitNG(new BigInteger[]{ srpParams.getN(), srpParams.getG() }
    )
    if (!srpConfigVerifier.accept(config))        {
            throw new TlsFatalAlert(AlertDescription.insufficient_security) {
    }
    this.srpSalt = srpParams.getS()
    // * RFC 5054 2.5.3: The client MUST abort the handshake with an "illegal_parameter" alert if
         * B % N = 0.
    // this.srpPeerCredentials = validatePublicValue(srpParams.getN(), srpParams.getB());
    this.srpClient = context.getCrypto().createSRP6Client(config)
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    let identity: Array<Int8> = srpIdentity.getSRPIdentity()
    let password: Array<Int8> = srpIdentity.getSRPPassword()
    let A: BigInt = srpClient.generateClientCredentials(srpSalt, identity, password)
    TlsSRPUtils.writeSRPParameter(A, output)
    context.getSecurityParametersHandshake().srpIdentity = Arrays.clone(identity)
    }

    public func processClientKeyExchange(input: InputStream) {
    // * RFC 5054 2.5.4: The server MUST abort the handshake with an "illegal_parameter" alert if
         * A % N = 0.
    // this.srpPeerCredentials = validatePublicValue(srpLoginParameters.getConfig().getExplicitNG()[0],            TlsSRPUtils.readSRPParameter(input));
    context.getSecurityParametersHandshake().srpIdentity = Arrays.clone(srpLoginParameters.getIdentity())
    }

    public func generatePreMasterSecret(): TlsSecret {
    let S: BigInt = (if(srpServer != null) { srpServer.calculateSecret(srpPeerCredentials) } else { srpClient.calculateSecret(srpPeerCredentials) })
    // TODO Check if this needs to be a fixed size
    ixed size        return context.getCrypto().createSecret(BigIntegers.asUnsignedByteArray(S))
    }

    static public func validatePublicValue(N: BigInt, val: BigInt): BigInt {
    val = val.mod(N)
    // Check that val % N != 0
    % N != 0        if (val == BigInteger.ZERO)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter);
        }
    return val
    }

}