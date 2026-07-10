// KeyScheduleEpoch.cj — 自动翻译
// 源: org.bouncycastle.mls.KeyScheduleEpoch
// 模块: bouncycastle::mls

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::hpke::HPKEContext
use bouncycastle::crypto::hpke::HPKEContextWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::PreSharedKeyID
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

class KeyScheduleEpoch {

    public func receiveExternalInit(kemOut: Array<Int8>): Array<Int8> {
    // do export (private key)
    ate key)        final int L = suite.getKDF().getHashLength();        final byte[] labelData = "MLS 1.0 external init secret".getBytes(StandardCharsets.UTF_8);        HPKEContext ctx = suite.getHPKE().setupBaseR(kemOut, externalKeyPair, new byte[0]);        return ctx.export(labelData, L)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(id)
    stream.write(index)
    stream.write(count)
    }

    static public func pskSecret(suite: MlsCipherSuite, psks: PSKWithSecret): Secret {
    let pskSecret: Secret = Secret.zero(suite)
    if (psks == null || psks.size == 0) {
        return pskSecret
    }
    let index: Int16 = 0
    let count: Int16 = psks.size.toInt16()
    while (byte[] pskLabel = MLSOutputStream.encode(label)) {
        , psk.secret);                Secret pskInput = pskExtracted.expandWithLabel(suite, "derived psk", pskLabel, suite.getKDF().getHashLength());                pskSecret = Secret.extract(suite, pskInput, pskSecret)
        index += 1;

                Secret pskExtracted = Secret.extract(suite, Secret.zero(suite
    }
    return pskSecret
    }

    static public func forMember(suite: MlsCipherSuite, initSecret: Secret, commitSecret: Secret, pskSecret: Secret, context: Array<Int8>): JoinSecrets {
    let preJoinerSecret: Secret = Secret.extract(suite, initSecret, commitSecret)
    let joinerSecret: Secret = preJoinerSecret.expandWithLabel(suite, "joiner", context, suite.getKDF().getHashLength())
    return JoinSecrets(suite, joinerSecret, pskSecret)
    }

    public func injectPskSecret(pskSecret: Secret) {
    this.memberSecret = Secret.extract(suite, joinerSecret, pskSecret)
    this.welcomeSecret = memberSecret.deriveSecret(suite, "welcome")
    this.welcomeKey = welcomeSecret.expand(suite, "key", suite.getAEAD().getKeySize())
    this.welcomeNonce = welcomeSecret.expand(suite, "nonce", suite.getAEAD().getNonceSize())
    }

    public func complete(treeSize: TreeSize, context: Array<Int8>): KeyScheduleEpoch {
    //            memberSecret = new Secret(suite.getKDF().extract(joinerSecret.value(), pskSecret(suite, null).value()));
    let epochSecret: Secret = memberSecret.expandWithLabel(suite, "epoch", context, suite.getKDF().getHashLength())
    let keySchedule: KeyScheduleEpoch = KeyScheduleEpoch(suite, treeSize, epochSecret)
    keySchedule.setJoinerSecret(joinerSecret)
    return keySchedule
    }

    public func getInitSecret(): Secret {
    return initSecret
    }

    public func getKEMOutput(): Array<Int8> {
    return kemOutput
    }

    public func getJoinerSecret(): Secret {
    return joinerSecret
    }

    public func setJoinerSecret(joinerSecret: Secret) {
    this.joinerSecret = joinerSecret
    }

    public func getEncryptionKeys(size: TreeSize): GroupKeySet {
    return GroupKeySet(suite, size, encryptionSecret)
    }

    static public func senderDataKeys(suite: MlsCipherSuite, senderDataSecretBytes: Array<Int8>, ciphertext: Array<Int8>): KeyGeneration {
    let senderDataSecret: Secret = Secret(senderDataSecretBytes)
    let sampleSize: Int64 = suite.getKDF().getHashLength()
    let sample: Array<Int8> = Array::copyOf(ciphertext, sampleSize)
    let keySize: Int64 = suite.getAEAD().getKeySize()
    let nonceSize: Int64 = suite.getAEAD().getNonceSize()
    let key: Secret = senderDataSecret.expandWithLabel(suite, "key", sample, keySize)
    let nonce: Secret = senderDataSecret.expandWithLabel(suite, "nonce", sample, nonceSize)
    return KeyGeneration(0, key, nonce)
    }

    static public func welcomeSecret(suite: MlsCipherSuite, joinerSecret: Array<Int8>, psk: PSKWithSecret): Secret {
    let pskSecret: Secret = JoinSecrets.pskSecret(suite, psk)
    let extract: Secret = new Secret(suite.getKDF().extract(joinerSecret, pskSecret.value()))
    return extract.deriveSecret(suite, "welcome")
    }

    static public func forCreator(suite: MlsCipherSuite, groupContext: Array<Int8>): KeyScheduleEpoch {
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    let initSecret: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    random.nextBytes(initSecret)
    let joinerSecret: JoinSecrets = JoinSecrets.forMember(suite, new Secret(initSecret), Secret.zero(suite), new Secret(new byte[0]), groupContext)
    //        TreeSize size = TreeSize.forLeaves(1);
    //        return joinerSecret.complete(size, groupContext);
    return KeyScheduleEpoch.joiner(suite, joinerSecret.joinerSecret.value(), ArrayList(), groupContext)
    }

    static public func forExternalJoiner(suite: MlsCipherSuite, treeSize: TreeSize, externalInitParams: ExternalInitParams, commitSecret: Secret, psks: PSKWithSecret, context: Array<Int8>): KeyScheduleEpoch {
    return JoinSecrets.forMember(suite, externalInitParams.initSecret, commitSecret, JoinSecrets.pskSecret(suite, psks), context).complete(treeSize, context)
    }

    public func startCommit(commitSecret: Secret, psks: PSKWithSecret, context: Array<Int8>): JoinSecrets {
    return JoinSecrets.forMember(suite, initSecret, commitSecret, JoinSecrets.pskSecret(suite, psks), context)
    }

    public func confirmationTag(confirmedTranscriptHash: Array<Int8>): Array<Int8> {
    return suite.getKDF().extract(confirmationKey.value(), confirmedTranscriptHash)
    }

    public func copy(): KeyScheduleEpoch {
    return KeyScheduleEpoch(suite, initSecret, senderDataSecret, exporterSecret, confirmationKey, membershipKey, resumptionPSK, epochAuthenticator, encryptionSecret, externalSecret, externalKeyPair, groupKeySet, joinerSecret)
    }

    static public func joiner(suite: MlsCipherSuite, joinerSecret: Array<Int8>, psks: PSKWithSecret, context: Array<Int8>): KeyScheduleEpoch {
    let size: TreeSize = TreeSize.forLeaves(1)
    let joinSecrets: JoinSecrets = new JoinSecrets(suite, new Secret(joinerSecret), psks)
    return joinSecrets.complete(size, context)
    }

    public func next(treeSize: TreeSize, externalInit: Array<Int8>, commitSecret: Secret, psks: PSKWithSecret, context: Array<Int8>): KeyScheduleEpoch {
    let currInitSecret: Secret = initSecret
    if (externalInit != null)        {
            currInitSecret = new Secret(externalInit) {
    }
    let joinSecrets: JoinSecrets = JoinSecrets.forMember(suite, currInitSecret, commitSecret, JoinSecrets.pskSecret(suite, psks), context)
    return joinSecrets.complete(treeSize, context)
    }

    public func MLSExporter(label: String, context: Array<Int8>, length: Int64): Array<Int8> {
    return exporterSecret.deriveSecret(suite, label).expandWithLabel(suite, "exported", suite.hash(context), length).value()
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: KeyScheduleEpoch = (o as KeyScheduleEpoch)
    // XXX(RLB): There no easy way to compare externalKeyPair values, so we skip that.
    // XXX(RLB): In general, we could probably be more parsimonious here.
    ip that.us here.        return suite == that.suite && initSecret == that.initSecret && senderDataSecret == that.senderDataSecret && exporterSecret == that.exporterSecret && confirmationKey == that.confirmationKey && membershipKey == that.membershipKey && resumptionPSK == that.resumptionPSK && epochAuthenticator == that.epochAuthenticator && groupKeySet == that.groupKeySet
    }

    public func getExternalPublicKey(): AsymmetricKeyParameter {
    return externalKeyPair.getPublic()
    }

}