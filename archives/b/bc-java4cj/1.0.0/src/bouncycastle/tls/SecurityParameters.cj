// SecurityParameters.cj — 自动翻译
// 源: org.bouncycastle.tls.SecurityParameters
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsSecret
use std::collection

class for {

    public func getEntity(): Int64 {
    return entity
    }

    public func isResumedSession(): Bool {
    return resumedSession
    }

    public func isRenegotiating(): Bool {
    return renegotiating
    }

    public func isSecureRenegotiation(): Bool {
    return secureRenegotiation
    }

    public func getCipherSuite(): Int64 {
    return cipherSuite
    }

    public func getClientCertTypes(): Array<Int16> {
    return clientCertTypes
    }

    public func getClientServerNames(): Vector {
    return clientServerNames
    }

    public func getClientSigAlgs(): Vector {
    return clientSigAlgs
    }

    public func getClientSigAlgsCert(): Vector {
    return clientSigAlgsCert
    }

    public func getClientSupportedGroups(): Array<Int64> {
    return clientSupportedGroups
    }

    public func getConnectionIDLocal(): Array<Int8> {
    return connectionIDLocal
    }

    public func getConnectionIDPeer(): Array<Int8> {
    return connectionIDPeer
    }

    public func getServerSigAlgs(): Vector {
    return serverSigAlgs
    }

    public func getServerSigAlgsCert(): Vector {
    return serverSigAlgsCert
    }

    public func getServerSupportedGroups(): Array<Int64> {
    return serverSupportedGroups
    }

    public func getCompressionAlgorithm(): Int16 {
    return CompressionMethod._null
    }

    public func getMaxFragmentLength(): Int16 {
    return maxFragmentLength
    }

    public func getPrfAlgorithm(): Int64 {
    return prfAlgorithm
    }

    public func getPRFAlgorithm(): Int64 {
    return prfAlgorithm
    }

    public func getPRFCryptoHashAlgorithm(): Int64 {
    return prfCryptoHashAlgorithm
    }

    public func getPRFHashLength(): Int64 {
    return prfHashLength
    }

    public func getVerifyDataLength(): Int64 {
    return verifyDataLength
    }

    public func getBaseKeyClient(): TlsSecret {
    return baseKeyClient
    }

    public func getBaseKeyServer(): TlsSecret {
    return baseKeyServer
    }

    public func getEarlyExporterMasterSecret(): TlsSecret {
    return earlyExporterMasterSecret
    }

    public func getEarlySecret(): TlsSecret {
    return earlySecret
    }

    public func getExporterMasterSecret(): TlsSecret {
    return exporterMasterSecret
    }

    public func getHandshakeSecret(): TlsSecret {
    return handshakeSecret
    }

    public func getMasterSecret(): TlsSecret {
    return masterSecret
    }

    public func getTrafficSecretClient(): TlsSecret {
    return trafficSecretClient
    }

    public func getTrafficSecretServer(): TlsSecret {
    return trafficSecretServer
    }

    public func getClientRandom(): Array<Int8> {
    return clientRandom
    }

    public func getServerRandom(): Array<Int8> {
    return serverRandom
    }

    public func getSessionHash(): Array<Int8> {
    return sessionHash
    }

    public func getSessionID(): Array<Int8> {
    return sessionID
    }

    public func getPSKIdentity(): Array<Int8> {
    return pskIdentity
    }

    public func getSRPIdentity(): Array<Int8> {
    return srpIdentity
    }

    public func getTLSServerEndPoint(): Array<Int8> {
    return tlsServerEndPoint
    }

    public func getTLSUnique(): Array<Int8> {
    return tlsUnique
    }

    public func isEncryptThenMAC(): Bool {
    return encryptThenMAC
    }

    public func isExtendedMasterSecret(): Bool {
    return extendedMasterSecret
    }

    public func isExtendedPadding(): Bool {
    return extendedPadding
    }

    public func isTruncatedHMac(): Bool {
    return truncatedHMac
    }

    public func getApplicationProtocol(): ProtocolName {
    return applicationProtocol
    }

    public func isApplicationProtocolSet(): Bool {
    return applicationProtocolSet
    }

    public func getLocalVerifyData(): Array<Int8> {
    return localVerifyData
    }

    public func getPeerVerifyData(): Array<Int8> {
    return peerVerifyData
    }

    public func getKeyExchangeAlgorithm(): Int64 {
    return keyExchangeAlgorithm
    }

    public func getLocalCertificate(): Certificate {
    return localCertificate
    }

    public func getPeerCertificate(): Certificate {
    return peerCertificate
    }

    public func getNegotiatedVersion(): ProtocolVersion {
    return negotiatedVersion
    }

    public func getNegotiatedGroup(): Int64 {
    return negotiatedGroup
    }

    public func getStatusRequestVersion(): Int64 {
    return statusRequestVersion
    }

    public func getClientCertificateType(): Int16 {
    return clientCertificateType
    }

    public func getServerCertificateType(): Int16 {
    return serverCertificateType
    }

    static public func clearSecret(secret: TlsSecret): TlsSecret {
    if (null != secret)        {
            secret.destroy() {
    }
    return null
    }

}