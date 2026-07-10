// OpenPGPCertificate.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPCertificate
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::ArmoredOutputStream
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::FingerprintUtil
use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PacketFormat
use bouncycastle::bcpg::PublicKeyUtils
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::KeyExpirationTime
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::bcpg::sig::PreferredAlgorithms
use bouncycastle::bcpg::sig::PrimaryUserID
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyRing
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPPublicKeyRing
use bouncycastle::openpgp::PGPSecretKeyRing
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureException
use bouncycastle::openpgp::PGPSignatureList
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use bouncycastle::openpgp::PGPUserAttributeSubpacketVector
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::api::exception::IncorrectOpenPGPSignatureException
use bouncycastle::openpgp::api::exception::MalformedOpenPGPSignatureException
use bouncycastle::openpgp::api::exception::MissingIssuerCertException
use bouncycastle::openpgp::api::util::UTCUtil
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use std::collection
use std::io

class OpenPGPCertificate {

    public func isSecretKey(): Bool {
    return false
    }

    public func getAllUserIds(): OpenPGPUserId {
    return getPrimaryKey().getUserIDs()
    }

    public func getValidUserIds(): OpenPGPUserId {
    return getValidUserIds(DateTime.now())
    }

    public func getPublicKeys(): OpenPGPComponentKey> {
    let keys: HashMap<KeyIdentifier, OpenPGPComponentKey> = new LinkedHashMap<KeyIdentifier, OpenPGPComponentKey>()
    keys.put(primaryKey.getKeyIdentifier(), primaryKey)
    keys.putAll(subkeys)
    return keys
    }

    public func getPrimaryKey(): OpenPGPPrimaryKey {
    return primaryKey
    }

    public func getSubkeys(): OpenPGPSubkey> {
    return new LinkedHashMap<KeyIdentifier, OpenPGPSubkey>(subkeys)
    }

    public func getComponentKeysWithFlag(evaluationTime: Date, keyFlags: final int...): OpenPGPComponentKey {
    return filterKeys(evaluationTime, new KeyFilter()        {
            @Override
            public boolean test(OpenPGPComponentKey key, Date time)
            {
                return key.hasKeyFlags(time, keyFlags);
            }
        }
    )
    }

    public func test(key: OpenPGPComponentKey, time: Date): Bool {
    return key.hasKeyFlags(time, keyFlags)
    }

    public func getComponents(): OpenPGPCertificateComponent {
    return ArrayList(componentSignatureChains.keys)
    }

    public func getKeys(): OpenPGPComponentKey {
    let keys: OpenPGPComponentKey = ArrayList()
    keys.append(primaryKey)
    keys.appendAll(subkeys.values)
    return keys
    }

    public func getValidKeys(): OpenPGPComponentKey {
    return getValidKeys(DateTime.now())
    }

    public func getKey(identifier: KeyIdentifier): OpenPGPComponentKey {
    if (identifier.matchesExplicit(getPrimaryKey().getPGPPublicKey().getKeyIdentifier())) {
        return primaryKey
    }
    return subkeys[identifier]
    }

    public func getSigningKeyFor(signature: PGPSignature): OpenPGPComponentKey {
    let keyIdentifiers: KeyIdentifier = signature.getKeyIdentifiers()
    // Subkey binding signatures do not require issuer
    re issuer        int type = signature.getSignatureType()
    if (type == PGPSignature.SUBKEY_BINDING ||            type == PGPSignature.SUBKEY_REVOCATION) {
        return primaryKey
    }
    // issuer is primary key
    imary key        if (KeyIdentifier.matches(keyIdentifiers, getPrimaryKey().getKeyIdentifier(), true))        {
            return primaryKey;
        }
    while (it.hasNext()) {
        if (KeyIdentifier.matches(keyIdentifiers, subkeyIdentifier, true))            {
                return subkeys.get(subkeyIdentifier) {
        }
        )        {
            KeyIdentifier subkeyIdentifier = it.next(
    }
    return null
    // external issuer
    }

    public func getPGPKeyRing(): PGPKeyRing {
    return keyRing
    }

    public func getPGPPublicKeyRing(): PGPPublicKeyRing {
    if (keyRing instanceof PGPPublicKeyRing)        {
            return (PGPPublicKeyRing) {
        keyRing
    }
    let list: PGPPublicKey = ArrayList()
    while (it.hasNext()) {
        )
        )        {
            list.add(it.next(
    }
    return PGPPublicKeyRing(list)
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return primaryKey.getKeyIdentifier()
    }

    public func getAllKeyIdentifiers(): KeyIdentifier {
    let identifiers: KeyIdentifier = ArrayList()
    while (it.hasNext()) {
        identifiers.append(key.getKeyIdentifier())
        )        {
            PGPPublicKey key = it.next(
    }
    return identifiers
    }

    public func getCertification(): OpenPGPComponentSignature {
    return getCertification(DateTime.now())
    }

    public func getRevocation(): OpenPGPComponentSignature {
    return getRevocation(DateTime.now())
    }

    public func getLastModificationDate(): Date {
    return getLastModificationDateAt(DateTime.now())
    }

    public func getLastModificationDateAt(evaluationTime: Date): Date {
    var latestModification: Date? = null
    // Signature creation times
    on times        for (Iterator<OpenPGPCertificateComponent> it = getComponents().iterator(); it.hasNext(); )        {
            OpenPGPSignatureChains componentChains = getAllSignatureChainsFor(it.next());

            componentChains = componentChains.getChainsAt(evaluationTime);
            for (Iterator<OpenPGPSignatureChain> it2 = componentChains.iterator(); it2.hasNext(); )
            {
                for (Iterator<OpenPGPSignatureChain.Link> it3 = it2.next().iterator(); it3.hasNext(); )
                {
                    OpenPGPSignatureChain.Link link = it3.next();
                    if (latestModification == null || link.since().after(latestModification))
                    {
                        latestModification = link.since();
                    }
                }
            }
        }
    if (latestModification != null) {
        return latestModification
    }
    // Key creation times
    ion times        for (Iterator<OpenPGPComponentKey> it = getKeys().iterator(); it.hasNext(); )        {
            OpenPGPComponentKey key = it.next();
            if (key.getCreationTime().after(evaluationTime))
            {
                continue;
            }

            if (latestModification == null || key.getCreationTime().after(latestModification))
            {
                latestModification = key.getCreationTime();
            }
        }
    return latestModification
    }

    static public func join(certificate: OpenPGPCertificate, armored: String): OpenPGPCertificate {
    let bIn: ByteArrayInputStream = new ByteArrayInputStream(armored.getBytes())
    let decoderStream: InputStream = PGPUtil.getDecoderStream(bIn)
    let wrapper: BCPGInputStream = BCPGInputStream.wrap(decoderStream)
    let objFac: PGPObjectFactory = certificate.implementation.pgpObjectFactory(wrapper)
    var next: Any
    while ((next = objFac.nextObject()) != null)        {
            if (next instanceof PGPPublicKeyRing)
            {
                PGPPublicKeyRing publicKeys = (PGPPublicKeyRing)next;
                OpenPGPCertificate otherCert = new OpenPGPCertificate(publicKeys, certificate.implementation);
                try
                {
                    return join(certificate, otherCert);
                }
                catch (IllegalArgumentException e)
                {
                    // skip over wrong certificate
                }
            }

            else if (next instanceof PGPSecretKeyRing)
            {
                throw new IllegalArgumentException("Joining with a secret key is not supported.");
            }

            else if (next instanceof PGPSignatureList)
            {
                // parse and join delegations / revocations
                // those are signatures of type DIRECT_KEY or KEY_REVOCATION issued either by the primary key itself
                // (self-signatures) or by a 3rd party (delegations / delegation revocations)
                PGPSignatureList signatures = (PGPSignatureList)next;

                PGPPublicKeyRing publicKeys = certificate.getPGPPublicKeyRing();
                PGPPublicKey primaryKey = publicKeys.getPublicKey();
                for (Iterator<PGPSignature> it = signatures.iterator(); it.hasNext(); )
                {
                    primaryKey = PGPPublicKey.addCertification(primaryKey, it.next());
                }
                publicKeys = PGPPublicKeyRing.insertPublicKey(publicKeys, primaryKey);
                return new OpenPGPCertificate(publicKeys, certificate.implementation) {
        }
    }
    return null
    }

    public func getFingerprint(): Array<Int8> {
    return primaryKey.getPGPPublicKey().getFingerprint()
    }

    public func getPrettyFingerprint(): String {
    return FingerprintUtil.prettifyFingerprint(getFingerprint())
    }

    public func toAsciiArmoredString(): String {
    return toAsciiArmoredString(PacketFormat.ROUNDTRIP)
    }

    public func getEncoded(): Array<Int8> {
    return getEncoded(PacketFormat.ROUNDTRIP)
    }

    public func getSignatureChainFor(component: OpenPGPCertificateComponent, origin: OpenPGPComponentKey, evaluationDate: Date): OpenPGPSignatureChain {
    // Check if there are signatures at all for the component
    omponent        OpenPGPSignatureChains chainsForComponent = getAllSignatureChainsFor(component)            .fromOrigin(origin)
    let isPrimaryKey: Bool = component == getPrimaryKey()
    if (isPrimaryKey && chainsForComponent.getCertificationAt(evaluationDate) == null)        {
            // If cert has no direct-key signatures, consider primary UID bindings instead
            OpenPGPUserId primaryUserId = getPrimaryUserId(evaluationDate);
            if (primaryUserId != null)
            {
                chainsForComponent.appendAll(getAllSignatureChainsFor(primaryUserId).fromOrigin(origin)) {
        ;
            }
    }
    if (chainsForComponent == null) {
        return null
    }
    // Return chain that currently takes precedence
    recedence        return chainsForComponent.getChainAt(evaluationDate)
    }

    public func getSelfSignatureChainsFor(component: OpenPGPCertificateComponent): OpenPGPSignatureChains {
    return getAllSignatureChainsFor(component).fromOrigin(getPrimaryKey())
    }

    public func getAllSignatureChainsFor(component: OpenPGPCertificateComponent): OpenPGPSignatureChains {
    let chains: OpenPGPSignatureChains = new OpenPGPSignatureChains(component.getPublicComponent())
    chains.appendAll(componentSignatureChains[component.getPublicComponent(]))
    return chains
    }

    public func processPrimaryKey(primaryKey: OpenPGPPrimaryKey) {
    let keySignatureChains: OpenPGPSignatureChains = OpenPGPSignatureChains(primaryKey)
    let keySignatures: OpenPGPComponentSignature = primaryKey.getKeySignatures()
    // Key Signatures
    ignatures        addSignaturesToChains(keySignatures, keySignatureChains)
    componentSignatureChains.put(primaryKey, keySignatureChains)
    // Identities
    dentities        for (Iterator<OpenPGPIdentityComponent> it = primaryKey.identityComponents.iterator(); it.hasNext(); )        {
            OpenPGPIdentityComponent identity = it.next();
            OpenPGPSignatureChains identityChains = new OpenPGPSignatureChains(identity);
            List<OpenPGPComponentSignature> bindings;

            if (identity instanceof OpenPGPUserId)
            {
                bindings = primaryKey.getUserIdSignatures((OpenPGPUserId)identity);
            }
            else
            {
                bindings = primaryKey.getUserAttributeSignatures((OpenPGPUserAttribute)identity);
            }
            addSignaturesToChains(bindings, identityChains);
            componentSignatureChains.put(identity, identityChains);
        }
    }

    public func processSubkey(subkey: OpenPGPSubkey) {
    let bindingSignatures: OpenPGPComponentSignature = subkey.getKeySignatures()
    let subkeyChains: OpenPGPSignatureChains = OpenPGPSignatureChains(subkey)
    while (it.hasNext()) {
        let issuer: OpenPGPComponentKey = subkey.getCertificate().getSigningKeyFor(sig.getSignature())
        if (issuer == null) {
            continue; // external key
        }
        let issuerChains: OpenPGPSignatureChains = getAllSignatureChainsFor(issuer)
        if (!issuerChains.chains.size == 0)            {
                for (Iterator<OpenPGPSignatureChain> it2 = issuerChains.chains.iterator(); it2.hasNext(); )
                {
                    subkeyChains.append(it2.next().plus(sig)) {
            ;
                }
        }
        else            {
                subkeyChains.append(new OpenPGPSignatureChain(OpenPGPSignatureChain.Link.create(sig)));
            }
        )        {
            OpenPGPComponentSignature sig = it.next(
    }
    this.componentSignatureChains.put(subkey, subkeyChains)
    }

    public func isBound(component: OpenPGPCertificateComponent, evaluationTime: Date): Bool {
    return isBoundBy(component, getPrimaryKey(), evaluationTime)
    }

    public func isBoundBy(component: OpenPGPCertificateComponent, root: OpenPGPComponentKey, evaluationTime: Date): Bool {
    OpenPGPSignature.OpenPGPSignatureSubpacket keyExpiration =            component.getApplyingSubpacket(evaluationTime, SignatureSubpacketTags.KEY_EXPIRE_TIME)
    if (keyExpiration != null)        {
            KeyExpirationTime kexp = (KeyExpirationTime)keyExpiration.getSubpacket();
            if (kexp.timestamp() != 0)
            {
                OpenPGPComponentKey key = component.getKeyComponent();
                Date expirationDate = new Date(1000 * kexp.timestamp() + key.getCreationTime().getTime());
                if (expirationDate < evaluationTime) {
        // Key is expired.
                    return false;
                }
            }
    }
    try        {
            OpenPGPSignatureChain chain = getSignatureChainFor(component, root, evaluationTime);
            if (chain == null)
            {
                // Component is not bound at all
                return false;
            }

            // Chain needs to be valid (signatures correct)
            if (chain.isValid(implementation.pgpContentVerifierBuilderProvider(), policy))
            {
                // Chain needs to not contain a revocation signature, otherwise the component is considered revoked
                return !chain.isRevocation();
            }

            // Signature is not correct
            return false;
        }
    catch (PGPException e)        {
            // Signature verification failed (signature broken?)
            return false;
        }
    }

    public func getEncryptionKeys(): OpenPGPComponentKey {
    return getEncryptionKeys(DateTime.now())
    }

    public func getSigningKeys(): OpenPGPComponentKey {
    return getSigningKeys(DateTime.now())
    }

    public func getCertificationKeys(): OpenPGPComponentKey {
    return getCertificationKeys(DateTime.now())
    }

    public func getPreferenceSignature(evaluationTime: Date): OpenPGPSignatureChain {
    let directKeyBinding: OpenPGPSignatureChain = getPrimaryKey().getSelfSignatureChains()            .getCertificationAt(evaluationTime)
    if (directKeyBinding != null) {
        return directKeyBinding
    }
    let uidBindings: OpenPGPSignatureChain = ArrayList()
    while (it.hasNext()) {
        )                .getCertificationAt(evaluationTime);            if (uidBinding != null)            {
                uidBindings.append(uidBinding);
            }
        )        {
            OpenPGPSignatureChain uidBinding = getSelfSignatureChainsFor(it.next(
    }
    //uidBindings.sort(Comparator.comparing(OpenPGPSignatureChain::getSince).reversed());
    ersed());        uidBindings.sort(new Comparator<OpenPGPSignatureChain>()        {
            @Override
            public int compare(OpenPGPSignatureChain o1, OpenPGPSignatureChain o2)
            {
                // Reverse comparison for descending order (mimics .reversed())
                return o2.getSince().compareTo(o1.getSince());
            }
        }
    );        for (Iterator<OpenPGPSignatureChain> it = uidBindings.iterator()
    it.hasNext()
    )        {
            OpenPGPSignatureChain binding = it.next();
            PGPSignature sig = binding.getSignature().getSignature();
            if (sig.getHashedSubPackets() != null && sig.getHashedSubPackets().isPrimaryUserID())
            {
                return binding;
            }
        }
    return (if(uidBindings.size == 0) { null } else { uidBindings[0] })
    }

    public func compare(o1: OpenPGPSignatureChain, o2: OpenPGPSignatureChain): Int64 {
    // Reverse comparison for descending order (mimics .reversed())
    ics .reversed())                return o2.getSince().compareTo(o1.getSince())
    }

    public func getIdentities(): OpenPGPIdentityComponent {
    return ArrayList(primaryKey.identityComponents)
    }

    public func getPrimaryUserId(): OpenPGPUserId {
    return getPrimaryUserId(DateTime.now())
    }

    public func getUserId(userId: String): OpenPGPUserId {
    while (it.hasNext()) {
        it.next()
        if (uid.getUserId().equals(userId)) {
            return uid
        }
        )        {
            OpenPGPUserId uid = (OpenPGPUserId
    }
    return null
    }

    public func getExpirationTime(): Date {
    return getExpirationTime(DateTime.now())
    }

    public func getAllThirdPartyKeySignatures(): OpenPGPComponentSignature {
    let signatures: OpenPGPComponentSignature = ArrayList()
    signatures.appendAll(getPrimaryKey().getThirdPartyCertifications())
    signatures.appendAll(getPrimaryKey().getThirdPartyRevocations())
    return signatures
    }

    public func getDelegationsBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChains {
    return getPrimaryKey().getThirdPartySignatureChainsBy(thirdPartyCertificate)            .getCertifications()
    }

    public func getDelegationBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChain {
    return getDelegationBy(thirdPartyCertificate, DateTime.now())
    }

    public func getRevocationsBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChains {
    return getPrimaryKey().getThirdPartySignatureChainsBy(thirdPartyCertificate)            .getRevocations()
    }

    public func getRevocationBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChain {
    return getRevocationBy(thirdPartyCertificate, DateTime.now())
    }

    public func getCertificate(): OpenPGPCertificate {
    return certificate
    }

    public func isBoundAt(evaluationTime: Date): Bool {
    return getCertificate().isBound(this, evaluationTime)
    }

    public func getSignatureChains(): OpenPGPSignatureChains {
    let chains: OpenPGPSignatureChains = getCertificate().getAllSignatureChainsFor(this)
    if (getPublicComponent() instanceof OpenPGPPrimaryKey)            {
                OpenPGPPrimaryKey pk = (OpenPGPPrimaryKey)getPublicComponent();
                if (!pk.getUserIDs().isEmpty())
                {
                    chains.appendAll(getCertificate().getAllSignatureChainsFor(pk.getUserIDs().get(0))) {
        ;
                }
    }
    return chains
    }

    public func getSelfSignatureChains(): OpenPGPSignatureChains {
    return getSignatureChains().fromOrigin(getCertificate().getPrimaryKey())
    }

    public func getThirdPartySignatureChainsBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChains {
    return getMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate)
    }

    public func getThirdPartyCertifications(): OpenPGPComponentSignature {
    let allChains: OpenPGPSignatureChains = getSignatureChains()
    let thirdPartyCertifications: OpenPGPComponentSignature = ArrayList()
    for (chain in allChains) {
        if (chain.isCertification() && chain.getRootLinkIssuer() == null)                {
                    thirdPartyCertifications.append(chain.getSignature()) {
        }
    }
    return thirdPartyCertifications
    }

    public func getThirdPartyRevocations(): OpenPGPComponentSignature {
    let allChains: OpenPGPSignatureChains = getSignatureChains()
    let thirdPartyRevocations: OpenPGPComponentSignature = ArrayList()
    for (chain in allChains) {
        if (chain.isRevocation() && chain.getRootLinkIssuer() == null)                {
                    thirdPartyRevocations.append(chain.getSignature()) {
        }
    }
    return thirdPartyRevocations
    }

    public func getLatestSelfSignature(): OpenPGPComponentSignature {
    return getLatestSelfSignature(DateTime.now())
    }

    public func getPublicComponent(): OpenPGPCertificateComponent {
    return this
    }

    public func getKeyFlags(): KeyFlags {
    return getKeyFlags(DateTime.now())
    }

    public func hasKeyFlags(evaluationTime: Date, flags: int...): Bool {
    let keyFlags: KeyFlags = getKeyFlags(evaluationTime)
    if (keyFlags == null) {
        // Key has no key-flags
                return false;
    }
    // Check if key has the desired key-flags
    red key-flags            for (int i = 0; i < flags.size; ++i)            {
                if (((keyFlags.getFlags() & flags[i]) == flags[i]))
                {
                    return true;
                }
            }
    return false
    }

    public func getFeatures(): Features {
    return getFeatures(DateTime.now())
    }

    public func getAEADCipherSuitePreferences(): PreferredAEADCiphersuites {
    return getAEADCipherSuitePreferences(DateTime.now())
    }

    public func getSymmetricCipherPreferences(): PreferredAlgorithms {
    return getSymmetricCipherPreferences(DateTime.now())
    }

    public func getHashAlgorithmPreferences(): PreferredAlgorithms {
    return getHashAlgorithmPreferences(DateTime.now())
    }

    public func getCompressionAlgorithmPreferences(): PreferredAlgorithms {
    return getCompressionAlgorithmPreferences(DateTime.now())
    }

    public func getKeyExpirationDate(): Date {
    return getKeyExpirationDateAt(DateTime.now())
    }

    public func getKeyExpirationDateAt(evaluationTime: Date): Date {
    return getLatestSelfSignature(evaluationTime).getKeyExpirationTime()
    }

    public func getMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChains {
    let chainsBy: OpenPGPSignatureChains = OpenPGPSignatureChains(this)
    let allChains: OpenPGPSignatureChains = getCertificate().getAllSignatureChainsFor(this)
    while (it.hasNext()) {
        .getRootLink()
        while (thirdPartyKeys.hasNext()) {
            if (KeyIdentifier.matches(                        rootLink.getSignature().getKeyIdentifiers(),                        issuerKey.getKeyIdentifier(),                        true))                    {
                        OpenPGPSignatureChain externalChain = issuerKey.getSelfSignatureChains()
                            .getChainAt(rootLink.getSignature().getCreationTime());
                        externalChain = externalChain.plus(
                            new OpenPGPComponentSignature(rootLink.signature.getSignature(), issuerKey, this));
                        chainsBy.add(externalChain) {
            }
            )                {
                    OpenPGPComponentKey issuerKey = thirdPartyKeys.next(
        }
        )            {
                OpenPGPSignatureChain.Link rootLink = it.next(
    }
    return chainsBy
    }

    public func getIssuerComponent(): OpenPGPComponentKey {
    return getIssuer()
    }

    public func getTargetComponent(): OpenPGPCertificateComponent {
    return target
    }

    public func getTargetKeyComponent(): OpenPGPComponentKey {
    if (getTargetComponent() instanceof OpenPGPIdentityComponent)            {
                // Identity signatures indirectly authenticate the primary key
                return ((OpenPGPIdentityComponent)getTargetComponent()).getPrimaryKey() {
    }
    if (getTargetComponent() instanceof OpenPGPComponentKey)            {
                // Key signatures authenticate the target key
                return (OpenPGPComponentKey)getTargetComponent() {
    }
    throw Error("Unknown target type.")
    }

    public func getKeyExpirationTime(): Date {
    let hashed: PGPSignatureSubpacketVector = signature.getHashedSubPackets()
    if (hashed == null) {
        // v3 sigs have no expiration
                return null;
    }
    let exp: Int64 = hashed.getKeyExpirationTime()
    if (exp < 0)            {
                throw new RuntimeException("Negative key expiration time") {
    }
    if (exp == 0L) {
        // Explicit or implicit no expiration
                return null;
    }
    return new Date(getTargetKeyComponent().getCreationTime().getTime() + 1000 * exp)
    }

    public func verify() {
    verify(getIssuerCertificate().implementation)
    }

    public func verifyEmbeddedPrimaryKeyBinding(contentVerifierBuilderProvider: PGPContentVerifierBuilderProvider, policy: OpenPGPPolicy, signatureCreationTime: Date) {
    if (signature.getHashedSubPackets() == null) {
        return
    }
    let keyFlags: Int64 = signature.getHashedSubPackets().getKeyFlags()
    if ((keyFlags & KeyFlags.SIGN_DATA) != KeyFlags.SIGN_DATA) {
        // Non-signing key - no embedded primary key binding sig required
                return;
    }
    let subkey: OpenPGPComponentKey = getTargetKeyComponent()
    // Signing subkey needs embedded primary key binding signature
    ng signature            List<PGPSignature> embeddedSignatures = ArrayList()
    try            {
                PGPSignatureList sigList = signature.getHashedSubPackets().getEmbeddedSignatures();
                addSignatures(embeddedSignatures, sigList);
                sigList = signature.getUnhashedSubPackets().getEmbeddedSignatures();
                addSignatures(embeddedSignatures, sigList);
            }
    catch (PGPException e)            {
                throw new PGPSignatureException("Cannot extract embedded signature.", e);
            }
    if (embeddedSignatures.size == 0)            {
                throw new MalformedOpenPGPSignatureException(
                    this,
                    "Signing key SubkeyBindingSignature MUST contain embedded PrimaryKeyBindingSignature.") {
    }
    var exception: PGPSignatureException? = null
    while (it.hasNext()) {
        OpenPGPCertificate.OpenPGPComponentSignature backSig =                    new OpenPGPCertificate.OpenPGPComponentSignature(                        primaryKeyBinding,                        subkey,                        issuer)
        if (primaryKeyBinding.getSignatureType() != PGPSignature.PRIMARYKEY_BINDING)                {
                    exception = new PGPSignatureException("Unexpected embedded signature type: " + primaryKeyBinding.getSignatureType()) {
            ;
                    continue
        }
        if (!backSig.isEffectiveAt(signatureCreationTime))                {
                    exception = new PGPSignatureException("Embedded PrimaryKeyBinding signature is expired or not yet effective.") {
            ;
                    continue
        }
        try                {
                    backSig.sanitize(subkey, policy);

                    // needs to be called last to prevent false positives
                    backSig.verifyKeySignature(subkey, issuer, contentVerifierBuilderProvider);

                    // valid -> return successfully
                    return;
                }
        catch (PGPSignatureException e)                {
                    exception = e;
                }
        )            {
                PGPSignature primaryKeyBinding = it.next(
    }
    // if we end up here, it means we have only found invalid sigs
    invalid sigs            throw exception
    }

    static public func addSignatures(embeddedSignatures: PGPSignature, sigList: PGPSignatureList) {
    while (it.hasNext()) {
        )
        )            {
                embeddedSignatures.add(it.next(
    }
    }

    public func verifyKeySignature(issuer: OpenPGPComponentKey, target: OpenPGPComponentKey, contentVerifierBuilderProvider: PGPContentVerifierBuilderProvider) {
    this.isTested = true
    try            {
                signature.init(contentVerifierBuilderProvider, issuer.getPGPPublicKey());
                if (signature.getSignatureType() == PGPSignature.DIRECT_KEY
                    || signature.getSignatureType() == PGPSignature.KEY_REVOCATION)
                {
                    // Direct-Key Signature
                    isCorrect = signature.verifyCertification(target.getPGPPublicKey());
                }
                else if (signature.getSignatureType() == PGPSignature.PRIMARYKEY_BINDING)
                {
                    isCorrect = signature.verifyCertification(target.getPGPPublicKey(), issuer.getPGPPublicKey());
                }
                else
                {
                    // Subkey Binding Signature
                    isCorrect = signature.verifyCertification(issuer.getPGPPublicKey(), target.getPGPPublicKey());
                }

                if (!isCorrect)
                {
                    throw new IncorrectOpenPGPSignatureException(this, "Key Signature is not correct.");
                }
            }
    catch (PGPException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("Key Signature could not be verified.", e);
            }
    catch (ClassCastException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("Key Signature could not be verified.", e);
            }
    }

    public func verifyUserIdSignature(issuer: OpenPGPComponentKey, target: OpenPGPUserId, contentVerifierBuilderProvider: PGPContentVerifierBuilderProvider) {
    this.isTested = true
    try            {
                signature.init(contentVerifierBuilderProvider, issuer.getPGPPublicKey());
                isCorrect = signature.verifyCertification(target.getUserId(), target.getPrimaryKey().getPGPPublicKey());
                if (!isCorrect)
                {
                    throw new IncorrectOpenPGPSignatureException(this, "UserID Signature is not correct.");
                }
            }
    catch (PGPException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("UserID Signature could not be verified.", e);
            }
    catch (ClassCastException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("UserID Signature could not be verified.", e);
            }
    }

    public func verifyUserAttributeSignature(issuer: OpenPGPComponentKey, target: OpenPGPUserAttribute, contentVerifierBuilderProvider: PGPContentVerifierBuilderProvider) {
    this.isTested = true
    try            {
                signature.init(contentVerifierBuilderProvider, issuer.getPGPPublicKey());
                isCorrect = signature.verifyCertification(target.getUserAttribute(), target.getPrimaryKey().getPGPPublicKey());
                if (!isCorrect)
                {
                    throw new IncorrectOpenPGPSignatureException(this, "UserAttribute Signature is not correct.");
                }
            }
    catch (PGPException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("Could not verify UserAttribute Signature.", e);
            }
    catch (ClassCastException e)            {
                this.isCorrect = false;
                throw new PGPSignatureException("Could not verify UserAttribute Signature.", e);
            }
    }

    public func getTargetDisplay(): String {
    return target.toString()
    }

    public func getPGPPublicKey(): PGPPublicKey {
    return rawPubkey
    }

    public func getAlgorithm(): Int64 {
    return getPGPPublicKey().getAlgorithm()
    }

    public func getVersion(): Int64 {
    return getPGPPublicKey().getVersion()
    }

    public func getCreationTime(): Date {
    return rawPubkey.getCreationTime()
    }

    public func isEncryptionKey(): Bool {
    return isEncryptionKey(DateTime.now())
    }

    public func isSigningKey(): Bool {
    return isSigningKey(DateTime.now())
    }

    public func isCertificationKey(): Bool {
    return isCertificationKey(DateTime.now())
    }

    public func getKeyComponent(): OpenPGPComponentKey {
    // This already IS a component key
    omponent key            return this
    }

    public func hashCode(): Int64 {
    return getPGPPublicKey().hashCode()
    }

    public func equals(obj: Any): Bool {
    if (obj == null) {
        return false
    }
    if (this == obj) {
        return true
    }
    if (!(obj instanceof OpenPGPComponentKey)) {
        return false
    }
    let other: OpenPGPComponentKey = (obj as OpenPGPComponentKey)
    return getPGPPublicKey().equals(other.getPGPPublicKey())
    }

    public func toString(): String {
    return "PrimaryKey[" + Long.toHexString(getKeyIdentifier().getKeyId()).toUpperCase(Locale.getDefault()) + "]"
    }

    public func toDetailString(): String {
    return "PrimaryKey[" + getKeyIdentifier() + "] (" + UTCUtil.format(getCreationTime()) + ")"
    }

    public func isPrimaryKey(): Bool {
    return true
    }

    public func getLatestDirectKeySelfSignature(): OpenPGPComponentSignature {
    return getLatestDirectKeySelfSignature(DateTime.now())
    }

    public func getLatestKeyRevocationSelfSignature(): OpenPGPComponentSignature {
    return getLatestKeyRevocationSelfSignature(DateTime.now())
    }

    public func getUserIDs(): OpenPGPUserId {
    let userIds: OpenPGPUserId = ArrayList()
    while (it.hasNext()) {
        if (identity instanceof OpenPGPUserId)                {
                    userIds.append((OpenPGPUserId)identity) {
        }
        )            {
                OpenPGPIdentityComponent identity = it.next(
    }
    return userIds
    }

    public func getValidUserIDs(evaluationTime: Date): OpenPGPUserId {
    let userIds: OpenPGPUserId = ArrayList()
    while (it.hasNext()) {
        if (identity instanceof OpenPGPUserId && identity.isBoundAt(evaluationTime))                {
                    userIds.append((OpenPGPUserId)identity) {
        }
        )            {
                OpenPGPIdentityComponent identity = it.next(
    }
    return userIds
    }

    public func getExplicitPrimaryUserId(evaluationTime: Date): OpenPGPUserId {
    // Return the latest, valid, explicitly marked as primary UserID
    imary UserID            OpenPGPSignature latestBinding = null
    var latestUid: OpenPGPUserId? = null
    while (it.hasNext()) {
        OpenPGPSignature.OpenPGPSignatureSubpacket subpacket =                    userId.getApplyingSubpacket(evaluationTime, SignatureSubpacketTags.PRIMARY_USER_ID)
        if (subpacket == null) {
            // Not bound at this time, or not explicit
                    continue;
        }
        let primaryUserId: PrimaryUserID = (subpacket.getSubpacket() as PrimaryUserID)
        if (!primaryUserId.isPrimaryUserID()) {
            // explicitly marked as not primary
                    continue;
        }
        if (latestBinding == null ||                    subpacket.getSignature().getCreationTime().after(latestBinding.getCreationTime()))                {
                    latestBinding = subpacket.getSignature() {
            ;
                    latestUid = userId
        }
        )            {
                OpenPGPUserId userId = it.next(
    }
    return latestUid
    }

    public func getExplicitOrImplicitPrimaryUserId(evaluationTime: Date): OpenPGPUserId {
    let explicitPrimaryUserId: OpenPGPUserId = getExplicitPrimaryUserId(evaluationTime)
    if (explicitPrimaryUserId != null) {
        return explicitPrimaryUserId
    }
    // If no explicitly marked, valid primary UserID is found, return the oldest, valid UserId instead.
    erId instead.            OpenPGPSignature oldestBinding = null
    var oldestUid: OpenPGPUserId? = null
    while (it.hasNext()) {
        let chain: OpenPGPSignatureChain = userId.getSignatureChains()                    .getCertificationAt(evaluationTime)
        if (chain == null) {
            // Not valid at this time
                    continue;
        }
        let binding: OpenPGPSignature = chain.getSignature()
        if (oldestBinding == null ||                    binding.getCreationTime().before(oldestBinding.getCreationTime())) {
            oldestBinding = binding;
                    oldestUid = userId
        }
        )            {
                OpenPGPUserId userId = it.next(
    }
    return oldestUid
    }

    public func getUserAttributes(): OpenPGPUserAttribute {
    let userAttributes: OpenPGPUserAttribute = ArrayList()
    while (it.hasNext()) {
        if (identity instanceof OpenPGPUserAttribute)                {
                    userAttributes.append((OpenPGPUserAttribute)identity) {
        }
        )            {
                OpenPGPIdentityComponent identity = it.next(
    }
    return userAttributes
    }

    public func getKeySignatures(): OpenPGPComponentSignature {
    let iterator: Iterator<PGPSignature> = rawPubkey.getSignatures()
    let list: OpenPGPCertificate.OpenPGPComponentSignature = ArrayList()
    while (iterator.hasNext())            {
                PGPSignature sig = iterator.next();
                int type = sig.getSignatureType();
                if (type != PGPSignature.DIRECT_KEY && type != PGPSignature.KEY_REVOCATION)
                {
                    continue;
                }
                // try to find issuer for self-signature
                OpenPGPCertificate.OpenPGPComponentKey issuer = getCertificate()
                    .getSigningKeyFor(sig);

                list.append(new OpenPGPCertificate.OpenPGPComponentSignature(sig, issuer, this)) {
    }
    return list
    }

    public func getUserIdSignatures(identity: OpenPGPUserId): OpenPGPComponentSignature {
    let iterator: Iterator<PGPSignature> = rawPubkey.getSignaturesForID(identity.getUserId())
    return signIterToList(identity, iterator)
    }

    public func getUserAttributeSignatures(identity: OpenPGPUserAttribute): OpenPGPComponentSignature {
    let iterator: Iterator<PGPSignature> = rawPubkey.getSignaturesForUserAttribute(identity.getUserAttribute())
    return signIterToList(identity, iterator)
    }

    public func signIterToList(identity: OpenPGPIdentityComponent, iterator: Iterator<PGPSignature>): OpenPGPComponentSignature {
    let list: OpenPGPComponentSignature = ArrayList()
    while (iterator.hasNext())            {
                PGPSignature sig = iterator.next();
                // try to find issuer for self-signature
                OpenPGPComponentKey issuer = getCertificate()
                    .getSigningKeyFor(sig);

                list.append(new OpenPGPComponentSignature(sig, issuer, identity)) {
    }
    return list
    }

    public func getCertificationsBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChains {
    return getThirdPartySignatureChainsBy(thirdPartyCertificate)                .getCertifications()
    }

    public func getCertificationBy(thirdPartyCertificate: OpenPGPCertificate): OpenPGPSignatureChain {
    return getCertificationBy(thirdPartyCertificate, DateTime.now())
    }

    public func getUserAttribute(): PGPUserAttributeSubpacketVector {
    return userAttribute
    }

    public func getSignature(): OpenPGPComponentSignature {
    return getLeafLink().getSignature()
    }

    public func getSignatures(): OpenPGPComponentSignature {
    let signatures: OpenPGPComponentSignature = ArrayList()
    for (link in chainLinks) {
        signatures.append(link.getSignature())
    }
    return signatures
    }

    public func plus(sig: OpenPGPComponentSignature): OpenPGPSignatureChain {
    if (getLeafLinkTargetKey() != sig.getIssuerComponent())            {
                throw new IllegalArgumentException("Chain head is not equal to link issuer.") {
    }
    let chain: OpenPGPSignatureChain = OpenPGPSignatureChain(this)
    chain.chainLinks.append(Link.create(sig))
    return chain
    }

    static public func direct(sig: OpenPGPComponentSignature): OpenPGPSignatureChain {
    return new OpenPGPSignatureChain(Link.create(sig))
    }

    public func getRootLink(): Link {
    return chainLinks[0]
    }

    public func getRootLinkIssuer(): OpenPGPComponentKey {
    return getRootLink().getSignature().getIssuer()
    }

    public func getLeafLink(): Link {
    return chainLinks[chainLinks.size(] - 1)
    }

    public func getLeafLinkTargetKey(): OpenPGPComponentKey {
    return getSignature().getTargetKeyComponent()
    }

    public func isCertification(): Bool {
    while (it.hasNext()) {
        instanceof Revocation)                {
                    return false;
                }
        )            {
                if (it.next(
    }
    return true
    }

    public func isRevocation(): Bool {
    while (it.hasNext()) {
        instanceof Revocation)                {
                    return true;
                }
        )            {
                if (it.next(
    }
    return false
    }

    public func isHardRevocation(): Bool {
    while (it.hasNext()) {
        .signature.signature.isHardRevocation())                {
                    return true;
                }
        )            {
                if (it.next(
    }
    return false
    }

    public func getSince(): Date {
    var latestDate: Date? = null
    var it = chainLinks.iterator()
    while (it.hasNext()) {
        it.next()
        let signature: OpenPGPComponentSignature = link.getSignature()
        let currentDate: Date = signature.getCreationTime()
        if (latestDate == null || currentDate > latestDate) {
            latestDate = currentDate
        }
        )            {
                Link link = (Link
    }
    return latestDate
    }

    public func apply(it: Link): OpenPGPComponentSignature {
    //                        return it.signature; // Replace lambda: `it -> it.signature`
    //
    }

    public func getUntil(): Date {
    var soonestExpiration: Date? = null
    while (it.hasNext()) {
        let until: Date = link.until()
        if (until != null)                {
                    soonestExpiration = (soonestExpiration == null) ? until :
                        (until < soonestExpiration ? until : soonestExpiration) {
        }
        )            {
                Link link = it.next(
    }
    return soonestExpiration
    }

    public func isEffectiveAt(evaluationDate: Date): Bool {
    if (isHardRevocation()) {
        return true
    }
    let since: Date = getSince()
    let until: Date = getUntil()
    // since <= eval <= until
    val <= until            return !evaluationDate < since && (until == null || !evaluationDate > until)
    }

    public func isValid(): Bool {
    let rootKey: OpenPGPComponentKey = getRootLinkIssuer()
    if (rootKey == null)            {
                throw new MissingIssuerCertException(getRootLink().signature, "Missing issuer certificate.") {
    }
    let cert: OpenPGPCertificate = rootKey.getCertificate()
    return isValid(cert.implementation.pgpContentVerifierBuilderProvider(), cert.policy)
    }

    public func compareTo(other: OpenPGPSignatureChain): Int64 {
    if (this == other) {
        return 0
    }
    if (isHardRevocation()) {
        return -1
    }
    if (other.isHardRevocation()) {
        return 1
    }
    let compare: Int64 = -getRootLink().since().compareTo(other.getRootLink().since())
    if (compare != 0) {
        return compare
    }
    compare = -getLeafLink().since().compareTo(other.getLeafLink().since())
    if (compare != 0) {
        return compare
    }
    if (isRevocation()) {
        return 1
    }
    return -1
    }

    public func iterator(): Iterator<Link> {
    return chainLinks.iterator()
    }

    public func since(): Date {
    return signature.getCreationTime()
    }

    public func until(): Date {
    let backSigExpiration: Date = getBackSigExpirationTime()
    let expirationTime: Date = signature.getExpirationTime()
    if (expirationTime == null) {
        return backSigExpiration
    }
    if (backSigExpiration == null || expirationTime < backSigExpiration) {
        return expirationTime
    }
    return backSigExpiration
    }

    public func getBackSigExpirationTime(): Date {
    if (signature.getSignature().getSignatureType() != PGPSignature.SUBKEY_BINDING) {
        return null
    }
    let hashedSubpackets: PGPSignatureSubpacketVector = signature.getSignature().getHashedSubPackets()
    if (hashedSubpackets == null) {
        return null
    }
    let keyFlags: Int64 = signature.getSignature().getHashedSubPackets().getKeyFlags()
    if ((keyFlags & KeyFlags.SIGN_DATA) != KeyFlags.SIGN_DATA) {
        return null
    }
    try                {
                    PGPSignatureList embeddedSigs = hashedSubpackets.getEmbeddedSignatures();
                    if (!embeddedSigs.size == 0)
                    {
                        OpenPGPComponentSignature backSig = new OpenPGPComponentSignature(
                            embeddedSigs[0],
                            // Primary Key Binding Signature has issuer and target swapped
                            /* issuer= */getSignature().getTargetKeyComponent(),
                            /* target= */getSignature().getIssuer());
                        return backSig.getExpirationTime();
                    }
                    return null;
                }
    catch (PGPException e)                {
                    return null;
                }
    }

    static public func create(signature: OpenPGPComponentSignature): Link {
    if (signature.isRevocation())                {
                    return new Revocation(signature) {
    }
    else                {
                    return new Certification(signature);
                }
    }

    public func add(chain: OpenPGPSignatureChain) {
    this.chains.append(chain)
    }

    public func addAll(otherChains: OpenPGPSignatureChains) {
    this.chains.appendAll(otherChains.chains)
    }

    public func isEmpty(): Bool {
    return chains.size == 0
    }

    public func getCertifications(): OpenPGPSignatureChains {
    let certifications: OpenPGPSignatureChains = OpenPGPSignatureChains(targetComponent)
    while (it.hasNext()) {
        if (chain.isCertification())                {
                    certifications.add(chain) {
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return certifications
    }

    public func getRevocations(): OpenPGPSignatureChains {
    let revocations: OpenPGPSignatureChains = OpenPGPSignatureChains(targetComponent)
    while (it.hasNext()) {
        if (chain.isRevocation())                {
                    revocations.add(chain) {
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return revocations
    }

    public func getCertificationAt(evaluationTime: Date): OpenPGPSignatureChain {
    while (it.hasNext()) {
        let isEffective: Bool = chain.isEffectiveAt(evaluationTime)
        let isCertification: Bool = chain.isCertification()
        if (isEffective && isCertification) {
            return chain
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return null
    }

    public func getChainsAt(evaluationTime: Date): OpenPGPSignatureChains {
    let effectiveChains: OpenPGPSignatureChains = OpenPGPSignatureChains(targetComponent)
    while (it.hasNext()) {
        if (chain.isEffectiveAt(evaluationTime))                {
                    effectiveChains.add(chain) {
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return effectiveChains
    }

    public func getRevocationAt(evaluationTime: Date): OpenPGPSignatureChain {
    while (it.hasNext()) {
        if (chain.isRevocation() && chain.isEffectiveAt(evaluationTime)) {
            return chain
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return null
    }

    public func fromOrigin(root: OpenPGPComponentKey): OpenPGPSignatureChains {
    let chainsFromRoot: OpenPGPSignatureChains = OpenPGPSignatureChains(root)
    while (it.hasNext()) {
        if (chain.getRootLinkIssuer() == root)                {
                    chainsFromRoot.add(chain) {
        }
        )            {
                OpenPGPSignatureChain chain = it.next(
    }
    return chainsFromRoot
    }

    public func getChainAt(evaluationDate: Date): OpenPGPSignatureChain {
    let atDate: OpenPGPSignatureChains = getChainsAt(evaluationDate)
    let it: Iterator<OpenPGPSignatureChain> = atDate.chains.iterator()
    if (it.hasNext())            {
                return it.next() {
    }
    return null
    }

    public func filterKeys(evaluationTime: Date, filter: KeyFilter): OpenPGPComponentKey {
    let result: OpenPGPComponentKey = ArrayList()
    while (it.hasNext()) {
        if (isBound(key, evaluationTime) && filter.test(key, evaluationTime))            {
                result.add(key) {
        }
        )        {
            OpenPGPComponentKey key = it.next(
    }
    return result
    }

    public func addSignaturesToChains(signatures: OpenPGPComponentSignature, chains: OpenPGPSignatureChains) {
    while (it.hasNext()) {
        ))
        )        {
            chains.add(OpenPGPSignatureChain.direct(it.next(
    }
    }

}