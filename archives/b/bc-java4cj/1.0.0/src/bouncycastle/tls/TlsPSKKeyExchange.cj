// TlsPSKKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsPSKKeyExchange
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCertificateRole
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::util::Arrays
use std::io

class TlsPSKKeyExchange {

    static public func checkKeyExchange(keyExchange: Int64): Int64 {
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DHE_PSK:
        case KeyExchangeAlgorithm.ECDHE_PSK:
        case KeyExchangeAlgorithm.PSK:
        case KeyExchangeAlgorithm.RSA_PSK:
            return keyExchange;
        default:
            throw new IllegalArgumentException("unsupported key exchange algorithm") {
    }
    }

    public func skipServerCredentials() {
    if (keyExchange == KeyExchangeAlgorithm.RSA_PSK)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    public func processServerCredentials(serverCredentials: TlsCredentials) {
    if (keyExchange != KeyExchangeAlgorithm.RSA_PSK)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    this.serverCredentials = TlsUtils.requireDecryptorCredentials(serverCredentials)
    }

    public func processServerCertificate(serverCertificate: Certificate) {
    if (keyExchange != KeyExchangeAlgorithm.RSA_PSK)        {
            throw new TlsFatalAlert(AlertDescription.unexpected_message) {
    }
    this.serverEncryptor = serverCertificate.getCertificateAt(0).createEncryptor(            TlsCertificateRole.RSA_ENCRYPTION)
    }

    public func generateServerKeyExchange(): Array<Int8> {
    this.psk_identity_hint = pskIdentityManager.getHint()
    if (this.psk_identity_hint == null && !requiresServerKeyExchange()) {
        return null
    }
    let buf: ByteArrayOutputStream = ByteArrayOutputStream()
    if (this.psk_identity_hint == null)        {
            TlsUtils.writeOpaque16(TlsUtils.EMPTY_BYTES, buf) {
    }
    else        {
            TlsUtils.writeOpaque16(this.psk_identity_hint, buf);
        }
    if (this.keyExchange == KeyExchangeAlgorithm.DHE_PSK)        {
            if (this.dhConfig == null)
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            TlsDHUtils.writeDHConfig(dhConfig, buf);

            this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH();

            generateEphemeralDH(buf) {
    }
    else if (this.keyExchange == KeyExchangeAlgorithm.ECDHE_PSK)        {
            if (this.ecConfig == null)
            {
                throw new TlsFatalAlert(AlertDescription.internal_error);
            }

            TlsECCUtils.writeECConfig(ecConfig, buf);

            this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH();

            generateEphemeralECDH(buf);
        }
    return buf.toByteArray()
    }

    public func requiresServerKeyExchange(): Bool {
    match (keyExchange) {
        case KeyExchangeAlgorithm.DHE_PSK =>
        case KeyExchangeAlgorithm.ECDHE_PSK =>
        return true
    }
    }

    public func processServerKeyExchange(input: InputStream) {
    this.psk_identity_hint = TlsUtils.readOpaque16(input)
    if (this.keyExchange == KeyExchangeAlgorithm.DHE_PSK)        {
            this.dhConfig = TlsDHUtils.receiveDHConfig(context, dhGroupVerifier, input);

            byte[] y = TlsUtils.readOpaque16(input, 1);

            this.agreement = context.getCrypto().createDHDomain(dhConfig).createDH();

            processEphemeralDH(y) {
    }
    else if (this.keyExchange == KeyExchangeAlgorithm.ECDHE_PSK)        {
            this.ecConfig = TlsECCUtils.receiveECDHConfig(context, input);

            byte[] point = TlsUtils.readOpaque8(input, 1);

            this.agreement = context.getCrypto().createECDomain(ecConfig).createECDH();

            processEphemeralECDH(point);
        }
    }

    public func processClientCredentials(clientCredentials: TlsCredentials) {
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func generateClientKeyExchange(output: OutputStream) {
    if (psk_identity_hint == null)        {
            pskIdentity.skipIdentityHint() {
    }
    else        {
            pskIdentity.notifyIdentityHint(psk_identity_hint);
        }
    let psk_identity: Array<Int8> = pskIdentity.getPSKIdentity()
    if (psk_identity == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    this.psk = pskIdentity.getPSK()
    if (psk == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    TlsUtils.writeOpaque16(psk_identity, output)
    context.getSecurityParametersHandshake().pskIdentity = Arrays.clone(psk_identity)
    if (this.keyExchange == KeyExchangeAlgorithm.DHE_PSK)        {
            generateEphemeralDH(output) {
    }
    else if (this.keyExchange == KeyExchangeAlgorithm.ECDHE_PSK)        {
            generateEphemeralECDH(output);
        }
    else if (this.keyExchange == KeyExchangeAlgorithm.RSA_PSK)        {
            this.preMasterSecret = TlsUtils.generateEncryptedPreMasterSecret(context, serverEncryptor, output);
        }
    }

    public func processClientKeyExchange(input: InputStream) {
    let psk_identity: Array<Int8> = TlsUtils.readOpaque16(input)
    this.psk = pskIdentityManager.getPSK(psk_identity)
    if (psk == null)        {
            throw new TlsFatalAlert(AlertDescription.unknown_psk_identity) {
    }
    context.getSecurityParametersHandshake().pskIdentity = psk_identity
    if (this.keyExchange == KeyExchangeAlgorithm.DHE_PSK)        {
            byte[] y = TlsUtils.readOpaque16(input, 1);

            processEphemeralDH(y) {
    }
    else if (this.keyExchange == KeyExchangeAlgorithm.ECDHE_PSK)        {
            byte[] point = TlsUtils.readOpaque8(input, 1);

            processEphemeralECDH(point);
        }
    else if (this.keyExchange == KeyExchangeAlgorithm.RSA_PSK)        {
            byte[] encryptedPreMasterSecret = TlsUtils.readEncryptedPMS(context, input);

            this.preMasterSecret = serverCredentials.decrypt(new TlsCryptoParameters(context), encryptedPreMasterSecret);
        }
    }

    public func generatePreMasterSecret(): TlsSecret {
    let other_secret: Array<Int8> = generateOtherSecret(psk.size)
    let buf: ByteArrayOutputStream = ByteArrayOutputStream(4 + other_secret.size + psk.size)
    TlsUtils.writeOpaque16(other_secret, buf)
    TlsUtils.writeOpaque16(psk, buf)
    psk.fill((byte)0)
    this.psk = null
    return context.getCrypto().createSecret(buf.toByteArray())
    }

    public func generateEphemeralDH(output: OutputStream) {
    let y: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque16(y, output)
    }

    public func generateEphemeralECDH(output: OutputStream) {
    let point: Array<Int8> = agreement.generateEphemeral()
    TlsUtils.writeOpaque8(point, output)
    }

    public func generateOtherSecret(pskLength: Int64): Array<Int8> {
    if (this.keyExchange == KeyExchangeAlgorithm.PSK) {
        return Array<Int8>(pskLength)
    }
    if (this.keyExchange == KeyExchangeAlgorithm.DHE_PSK            || this.keyExchange == KeyExchangeAlgorithm.ECDHE_PSK)        {
            if (agreement != null)
            {
                return agreement.calculateSecret().extract() {
        ;
            }
    }
    if (this.keyExchange == KeyExchangeAlgorithm.RSA_PSK)        {
            if (preMasterSecret != null)
            {
                return this.preMasterSecret.extract() {
        ;
            }
    }
    throw TlsFatalAlert(AlertDescription.internal_error)
    }

    public func processEphemeralDH(y: Array<Int8>) {
    this.agreement.receivePeerValue(y)
    }

    public func processEphemeralECDH(point: Array<Int8>) {
    TlsECCUtils.checkPointEncoding(ecConfig.getNamedGroup(), point)
    this.agreement.receivePeerValue(point)
    }

}