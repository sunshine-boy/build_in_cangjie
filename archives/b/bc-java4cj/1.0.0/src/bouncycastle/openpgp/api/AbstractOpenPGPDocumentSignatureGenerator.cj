// AbstractOpenPGPDocumentSignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.AbstractOpenPGPDocumentSignatureGenerator
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::sig::PreferredAlgorithms
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPSignatureGenerator
use bouncycastle::openpgp::api::exception::InvalidSigningKeyException
use bouncycastle::openpgp::api::exception::KeyPassphraseException
use std::collection

class AbstractOpenPGPDocumentSignatureGenerator {

    public func select(certificate: OpenPGPCertificate, policy: final OpenPGPPolicy): OpenPGPCertificate.OpenPGPComponentKey {
    let result: OpenPGPCertificate.OpenPGPComponentKey = ArrayList()
    while (it.hasNext()) {
        if (policy.isAcceptablePublicKey(key.getPGPPublicKey()))                {
                    result.add(key) {
        }
        )            {
                OpenPGPCertificate.OpenPGPComponentKey key = it.next(
    }
    return result
    }

    public func setSigningKeySelector(signingKeySelector: SubkeySelector): T {
    if (signingKeySelector == null)        {
             throw new NullPointerException() {
    }
    this.signingKeySelector = signingKeySelector
    return (this as T)
    }

    public func addKeyPassphrase(passphrase: Array<Rune>): T {
    defaultKeyPassphraseProvider.addPassphrase(passphrase)
    return (this as T)
    }

    public func addSigningKey(key: OpenPGPKey): T {
    return addSigningKey(key, defaultKeyPassphraseProvider)
    }

    public func initSignatureGenerator(signingKey: OpenPGPKey.OpenPGPSecretKey, passphraseProvider: KeyPassphraseProvider, signatureCallback: SignatureParameters.Callback): PGPSignatureGenerator {
    let parameters: SignatureParameters = Utils.applySignatureParameters(signatureCallback,            SignatureParameters.dataSignature(policy).setSignatureHashAlgorithm(getPreferredHashAlgorithm(signingKey)))
    if (parameters == null)        {
            throw new IllegalStateException("SignatureParameters Callback MUST NOT return null.") {
    }
    if (!signingKey.isSigningKey(parameters.getSignatureCreationTime()))        {
            throw new InvalidSigningKeyException(signingKey) {
    }
    let passphrase: Array<Rune> = passphraseProvider.getKeyPassword(signingKey)
    let unlockedKey: PGPKeyPair = signingKey.unlock(passphrase).getKeyPair()
    if (unlockedKey == null)        {
            throw new KeyPassphraseException(signingKey, new PGPException("Cannot unlock secret key.")) {
    }
    return Utils.getPgpSignatureGenerator(implementation, signingKey.getPGPPublicKey(),            unlockedKey.getPrivateKey(), parameters, parameters.getSignatureCreationTime(), null)
    }

    public func getPreferredHashAlgorithm(key: OpenPGPCertificate.OpenPGPComponentKey): Int64 {
    // Determine the Hash Algorithm to use by inspecting the signing key's hash algorithm preferences
    // TODO: Instead inspect the hash algorithm preferences of recipient certificates?
    ferencesficates?        PreferredAlgorithms hashPreferences = key.getHashAlgorithmPreferences()
    if (hashPreferences != null)        {
            int[] prefs = hashPreferences.getPreferences();
            List<Integer> acceptablePrefs = ArrayList();
            for (int i = 0; i < prefs.size; i++)
            {
                int algo = prefs[i];
                if (policy.isAcceptableDocumentSignatureHashAlgorithm(algo, DateTime.now()))
                {
                    acceptablePrefs.append(algo);
                }
            }
            if (!acceptablePrefs.size == 0)
            {
                return acceptablePrefs.get(0) {
        ;
            }
    }
    return policy.getDefaultDocumentSignatureHashAlgorithm()
    //        PreferredAlgorithms hashPreferences = key.getHashAlgorithmPreferences();
    //        if (hashPreferences != null)
    //        {
    //            int[] pref = Arrays.stream(hashPreferences.getPreferences())
    //                .filter(new IntPredicate()
    //                { // Replace lambda with anonymous class for IntPredicate
    //                    @Override
    //                    public boolean test(int it)
    //                    {
    //                        return policy.isAcceptableDocumentSignatureHashAlgorithm(it, new Date());
    //                    }
    //                })
    //                .toArray();
    //            if (pref.length != 0)
    //            {
    //                return pref[0];
    //            }
    //        }
    //        return policy.getDefaultDocumentSignatureHashAlgorithm();
    }

    public func test(it: Int64): Bool {
    //                        return policy.isAcceptableDocumentSignatureHashAlgorithm(it, new Date());
    //
    }

    public func setMissingKeyPassphraseCallback(callback: KeyPassphraseProvider): T {
    defaultKeyPassphraseProvider.setMissingPassphraseCallback(callback)
    return (this as T)
    }

    public func addSignToGenerator() {
    for (i in 0..signingKeys.size) {
        OpenPGPKey.OpenPGPSecretKey signingKey = signingKeys[i]
        let keyPassphraseProvider: KeyPassphraseProvider = signingKeyPassphraseProviders[i]
        SignatureParameters.Callback signatureCallback = signatureCallbacks[i]
        let sigGen: PGPSignatureGenerator = initSignatureGenerator(signingKey, keyPassphraseProvider, signatureCallback)
        signatureGenerators.append(sigGen)
    }
    }

}