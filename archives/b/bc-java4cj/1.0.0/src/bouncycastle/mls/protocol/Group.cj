// Group.cj — 自动翻译
// 源: org.bouncycastle.mls.protocol.Group
// 模块: bouncycastle::mls::protocol

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::mls::GroupKeySet
use bouncycastle::mls::KeyScheduleEpoch
use bouncycastle::mls::TranscriptHash
use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::TreeKEM::LeafNode
use bouncycastle::mls::TreeKEM::LeafNodeSource
use bouncycastle::mls::TreeKEM::NodeIndex
use bouncycastle::mls::TreeKEM::TreeKEMPrivateKey
use bouncycastle::mls::TreeKEM::TreeKEMPublicKey
use bouncycastle::mls::codec::AuthenticatedContent
use bouncycastle::mls::codec::Capabilities
use bouncycastle::mls::codec::Commit
use bouncycastle::mls::codec::ContentType
use bouncycastle::mls::codec::Credential
use bouncycastle::mls::codec::Extension
use bouncycastle::mls::codec::ExtensionType
use bouncycastle::mls::codec::ExternalSender
use bouncycastle::mls::codec::FramedContent
use bouncycastle::mls::codec::GroupContext
use bouncycastle::mls::codec::GroupInfo
use bouncycastle::mls::codec::GroupSecrets
use bouncycastle::mls::codec::KeyPackage
use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSMessage
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::PSKType
use bouncycastle::mls::codec::PreSharedKeyID
use bouncycastle::mls::codec::PrivateMessage
use bouncycastle::mls::codec::Proposal
use bouncycastle::mls::codec::ProposalOrRef
use bouncycastle::mls::codec::ProposalType
use bouncycastle::mls::codec::ProtocolVersion
use bouncycastle::mls::codec::PublicMessage
use bouncycastle::mls::codec::ResumptionPSKUsage
use bouncycastle::mls::codec::Sender
use bouncycastle::mls::codec::SenderType
use bouncycastle::mls::codec::UpdatePath
use bouncycastle::mls::codec::Welcome
use bouncycastle::mls::codec::WireFormat
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::util::Arrays
use std::collection
use std::io
use std::security

class Group {

    public func getEpochAuthenticator(): Array<Int8> {
    return epochAuthenticator
    }

    public func getSuite(): MlsCipherSuite {
    return reinit.getSuite()
    }

    public func createWelcome(encSk: AsymmetricCipherKeyPair, sigSk: Array<Int8>, leafNode: LeafNode, keyPackages: KeyPackage, leafSecret: Array<Int8>, options: CommitOptions): GroupWithMessage {
    // Create new empty group with the appropriate PSK
    ropriate PSK            Group newGroup = new Group(                reinit.getGroupID(),                reinit.getSuite(),                encSk,                sigSk,                leafNode,                reinit.getExtensions()            )
    newGroup.resumptionPSKs.put(new EpochRef(priorGroupID, priorEpoch), resumptionPsk)
    // Create Add proposals
    Add proposals            List<Proposal> proposals = ArrayList()
    for (kp in keyPackages) {
        proposals.append(newGroup.addProposal(kp))
    }
    // Create PSK proposal
    PSK proposal            byte[] nonce = new byte[suite.getKDF().getHashLength()]
    random.nextBytes(nonce)
    proposals.append(Proposal.preSharedKey(PreSharedKeyID.resumption(ResumptionPSKUsage.REINIT, priorGroupID, priorEpoch, nonce)))
    // Commit the Add and PSK proposals
    PSK proposals            CommitOptions opts = new CommitOptions(                proposals,                options.inlineTree,                options.forcePath,                options.leafNodeOptions            )
    let gwm: GroupWithMessage = newGroup.commit(new Secret(leafSecret), opts, new MessageOptions(), new CommitParameters(ResumptionPSKUsage.REINIT))
    gwm.message.wireFormat = WireFormat.mls_welcome
    return gwm
    }

    public func handleWelcome(initSk: AsymmetricCipherKeyPair, encSk: AsymmetricCipherKeyPair, sigSk: AsymmetricCipherKeyPair, keyPackage: KeyPackage, welcome: MLSMessage, tree: TreeKEMPublicKey): Group {
    let resumptionPsks: HashMap<EpochRef, Array<Int8>> = HashMap()
    resumptionPsks.put(new EpochRef(priorGroupID, priorEpoch), resumptionPsk)
    let suite: MlsCipherSuite = welcome.getCipherSuite()
    let newGroup: Group = new Group(                suite.getHPKE().serializePrivateKey(initSk.getPrivate()),                encSk,                suite.serializeSignaturePrivateKey(sigSk.getPrivate()),                keyPackage,                welcome.welcome,                tree,                HashMap(),                resumptionPsks            )
    if (newGroup.suite.getSuiteID() != reinit.getSuite().getSuiteID())            {
                throw new Exception("Attempt to reinit with the wrong ciphersuite") {
    }
    if (newGroup.epoch != 1)            {
                throw new Exception("Reinit not done at the beginning of the group") {
    }
    return newGroup
    }

    public func getMessage(): MLSMessage {
    return message
    }

    public func getCredential(): Credential {
    return credential
    }

    public func getCapabilities(): Capabilities {
    return capabilities
    }

    public func getExtensions(): Extension {
    return extensions
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let epochRef: EpochRef = (o as EpochRef)
    if (epoch != epochRef.epoch) {
        return false
    }
    return Arrays.areEqual(id, epochRef.id)
    }

    public func hashCode(): Int64 {
    let result: Int64 = Arrays.hashCode(id)
    result = 31 * result + (int)(epoch ^ (epoch >>> 32))
    return result
    }

    public func insertExternalPsk(pskID: Secret, pskSecret: Array<Int8>) {
    externalPSKs.put(pskID, pskSecret)
    }

    public func getKeySchedule(): KeyScheduleEpoch {
    return keySchedule
    }

    public func getTree(): TreeKEMPublicKey {
    return tree
    }

    public func getEpoch(): Int64 {
    return epoch
    }

    public func getGroupID(): Array<Int8> {
    return groupID
    }

    public func getIndex(): LeafIndex {
    return index
    }

    public func getGroupInfo(inlineTree: Bool): MLSMessage {
    let groupInfo: GroupInfo = new GroupInfo(            new GroupContext(                suite,                groupID,                epoch,                tree.getRootHash(),                transcriptHash.getConfirmed(),                extensions            ),            ArrayList(),            keySchedule.confirmationTag(transcriptHash.getConfirmed())        )
    let externalPub: Array<Int8> = suite.getHPKE().serializePublicKey(keySchedule.getExternalPublicKey())
    let stream: MLSOutputStream = MLSOutputStream()
    stream.writeOpaque(externalPub)
    groupInfo.getExtensions().add(new Extension(ExtensionType.EXTERNAL_PUB, stream.toByteArray()))
    if (inlineTree)        {
            groupInfo.getExtensions().add(new Extension(ExtensionType.RATCHET_TREE, MLSOutputStream.encode(tree))) {
    }
    groupInfo.sign(tree, index, suite.deserializeSignaturePrivateKey(identitySk))
    let msg: MLSMessage = MLSMessage(WireFormat.mls_group_info)
    msg.groupInfo = groupInfo
    return msg
    }

    public func tree(): kem {
    pendingProposals = ArrayList()
    suite = welcome.getSuite()
    epoch = 0
    identitySk = sigSk
    externalPSKs = HashMap()
    externalPSKs.putAll(externalPsks)
    this.resumptionPSKs = HashMap()
    this.resumptionPSKs.putAll(resumptionPsks)
    let kpi: Int64 = welcome.find(keyPackage)
    if (kpi == -1)        {
            throw new Exception("Welcome not intended for key package") {
    }
    if (keyPackage.getSuite().getSuiteID() != welcome.getSuite().getSuiteID())        {
            throw new Exception("Ciphersuite mismatch") {
    }
    // Decrypting GroupSecrets and checking PSKs
    king PSKs        GroupSecrets secrets = welcome.decryptSecrets(kpi, initSk)
    let psks: KeyScheduleEpoch.PSKWithSecret = resolve(secrets.psks)
    // Decrypting GroupInfo
    GroupInfo        GroupInfo groupInfo = welcome.decrypt(secrets.joiner_secret, psks)
    if (groupInfo.getSuite().getSuiteID() != suite.getSuiteID())        {
            throw new Exception("GroupInfo and Welcome ciphersuites disagree") {
    }
    // Get tree from argument or from extension
    let tree: extension = TreeKEMPublicKey.clone(importTree(groupInfo.getGroupContext().getTreeHash(), treeIn, groupInfo.getExtensions()))
    // Verifying GroupInfo signature
    signature        if (!groupInfo.verify(suite, tree))        {
            throw new Exception("Invalid GroupInfo");
        }
    // Set the GroupSecrets and GroupInfo
    let epoch: GroupInfo = groupInfo.getEpoch()
    groupID = groupInfo.getGroupID()
    transcriptHash = new TranscriptHash(suite, groupInfo.getGroupContext().getConfirmedTranscriptHash().clone(), null)
    transcriptHash.updateInterim(groupInfo.getConfirmationTag())
    extensions = ArrayList()
    extensions.appendAll(groupInfo.getGroupContext().getExtensions())
    // Create the TreeKEMPrivateKey
    rivateKey        int i = tree.find(keyPackage.getLeafNode())
    if (i == -1)        {
            throw new Exception("New joiner not in tree") {
    }
    index = new LeafIndex(i)
    let ancestor: NodeIndex = index.commonAncestor(groupInfo.getSigner())
    var pathSecret: Secret
    if (secrets.path_secret != null)        {
            pathSecret = new Secret(secrets.path_secret.getPathSecret()) {
    }
    else        {
            pathSecret = new Secret(new byte[0]);
        }
    treePriv = TreeKEMPrivateKey.joiner(tree, index, leafSk, ancestor, pathSecret)
    // Ratchet forward into current epoch
    ent epoch        byte[] groupCtx = MLSOutputStream.encode(getGroupContext())
    keySchedule = KeyScheduleEpoch.joiner(suite, secrets.joiner_secret, psks, groupCtx)
    keys = keySchedule.getEncryptionKeys(tree.getSize())
    // Verify confirmation tag
    ation tag        byte[] confirmationTag = keySchedule.confirmationTag(transcriptHash.getConfirmed())
    if (!Arrays.constantTimeAreEqual(confirmationTag, groupInfo.getConfirmationTag()))        {
            throw new Exception("Confirmation failed to verify") {
    }
    }

    public func handle(mlsMessageBytes: Array<Int8>, cachedGroup: Group): Group {
    return handle(mlsMessageBytes, cachedGroup, null)
    }

    public func inferCommitType(sender: LeafIndex, proposals: CachedProposal, expectedParams: CommitParameters): CommitParameters {
    // If an expected type was provided, validate against it
    ainst it        if (expectedParams != null)        {
            boolean specifically = false;
            switch (expectedParams.paramID)
            {
            case NORMAL_COMMIT_PARAMS:
                specifically = (sender != null) && validateNormalCachedProposals(proposals, sender);
                break;
            case EXTERNAL_COMMIT_PARAMS:
                specifically = (sender == null) && validateExternalCachedProposals(proposals);
                break;
            case RESTART_COMMIT_PARAMS:
                specifically = (sender != null) && validateRestartCachedProposals(proposals, expectedParams.allowedUsage);
                break;
            case REINIT_COMMIT_PARAMS:
                specifically = (sender != null) && validateReInitCachedProposals(proposals);
                break;
            }
            if (!specifically)
            {
                throw new Exception("Invalid proposal list");
            }

            return expectedParams;
        }
    // Otherwise, check to see if this is a valid external or normal commit
    al commit        if ((sender == null) && validateExternalCachedProposals(proposals))        {
            return new CommitParameters(EXTERNAL_COMMIT_PARAMS);
        }
    if ((sender != null) && validateNormalCachedProposals(proposals, sender))        {
            return new CommitParameters(NORMAL_COMMIT_PARAMS) {
    }
    throw Error("Invalid proposal list")
    }

    public func createBranch(groupID: Array<Int8>, encryptionKeyPair: AsymmetricCipherKeyPair, signatureKeyPair: AsymmetricCipherKeyPair, leafNode: LeafNode, extList: Extension, keyPackages: KeyPackage, leafSecret: Array<Int8>, commitOptions: CommitOptions): GroupWithMessage {
    // Create a new empty group with the appropriate PSK
    iate PSK        Group newGroup = new Group(groupID, suite, encryptionKeyPair, suite.serializeSignaturePrivateKey(signatureKeyPair.getPrivate()), leafNode, extensions)
    newGroup.resumptionPSKs.put(new EpochRef(this.groupID, this.epoch), this.keySchedule.resumptionPSK.value().clone())
    // Create Add proposals
    proposals        List<Proposal> proposals = ArrayList()
    for (kp in keyPackages) {
        proposals.append(newGroup.addProposal(kp))
    }
    // Create PSK Proposal
    Proposal        byte[] nonce = new byte[suite.getKDF().getHashLength()]
    random.nextBytes(nonce)
    proposals.append(Proposal.preSharedKey(PreSharedKeyID.resumption(ResumptionPSKUsage.BRANCH, this.groupID, this.epoch, nonce)))
    // Commit the Add and PSK proposals
    proposals        CommitOptions opts = new CommitOptions(            proposals,            commitOptions.inlineTree,            commitOptions.forcePath,            commitOptions.leafNodeOptions        )
    let gwm: GroupWithMessage = newGroup.commit(new Secret(leafSecret), opts, new MessageOptions(), new CommitParameters(ResumptionPSKUsage.BRANCH))
    gwm.message.wireFormat = WireFormat.mls_welcome
    return gwm
    }

    public func handleBranch(initSk: AsymmetricCipherKeyPair, encSk: AsymmetricCipherKeyPair, sigSk: AsymmetricCipherKeyPair, keyPackage: KeyPackage, welcome: MLSMessage, tree: TreeKEMPublicKey): Group {
    let resumptionPsks: HashMap<EpochRef, Array<Int8>> = HashMap()
    resumptionPsks.put(new EpochRef(this.groupID, this.epoch), this.keySchedule.resumptionPSK.value().clone())
    let branchGroup: Group = new Group(            suite.getHPKE().serializePrivateKey(initSk.getPrivate()),            encSk,            suite.serializeSignaturePrivateKey(sigSk.getPrivate()),            keyPackage,            welcome.welcome,            tree,            HashMap(),            resumptionPsks        )
    if (branchGroup.suite.getSuiteID() != suite.getSuiteID())        {
            throw new Exception("Attempt to branch with a different ciphersuite") {
    }
    if (branchGroup.epoch != 1)        {
            throw new Exception("Branch not done at the beginning of the group") {
    }
    return branchGroup
    }

    public func handleReinitCommit(commitMessage: MLSMessage): Tombstone {
    // Verify the signature and process the commit
    e commit        AuthenticatedContent auth = unprotectToContentAuth(commitMessage)
    if (!verifyAuth(auth))        {
            throw new Exception("Message signature failed to verify") {
    }
    let newGroup: Group = handle(auth, null, new CommitParameters(REINIT_COMMIT_PARAMS))
    // Extract the reinit and create the tombstone
    tombstone        Commit commit = auth.getContent().getCommit()
    let proposals: CachedProposal = mustResolve(commit.getProposals(), null)
    if (!validateReinitProposals(proposals))        {
            throw new Exception("Invalid proposals for reinit") {
    }
    let reinitProposal: CachedProposal = proposals[0]
    return new Tombstone(newGroup, reinitProposal.proposal.getReInit())
    }

    static public func externalJoin(leafSecret: Secret, sigSk: AsymmetricCipherKeyPair, keyPackage: KeyPackage, groupInfo: GroupInfo, tree: TreeKEMPublicKey, msgOptions: MessageOptions, removePrior: LeafIndex, psks: byte[]>): GroupWithMessage {
    // Create a preliminary group
    ry group        Group initialGroup = new Group(sigSk, groupInfo, tree)
    let suite: MlsCipherSuite = keyPackage.getSuite()
    // Look up the external public key for the group
    the group        byte[] extPub = null
    for (ext in groupInfo.getExtensions() {
        )        {
            if (extPub != null)
            {
                break;
            }
            extPub = ext.getExternalPub()
    }
    if (extPub == null)        {
            throw new Exception("No external pub in GroupInfo") {
    }
    // Insert an ExternalInit proposal
    proposal        CommitOptions options = new CommitOptions()
    KeyScheduleEpoch.ExternalInitParams extParams = new KeyScheduleEpoch.ExternalInitParams(            suite, suite.getHPKE().deserializePublicKey(extPub))
    options.extraProposals.append(Proposal.externalInit(extParams.getKEMOutput()))
    // Evict a prior appearance if required
    required        if (removePrior != null)        {
            Proposal remove = initialGroup.removeProposal(removePrior);
            options.extraProposals.append(remove);
        }
    // Inject PKSs
    ject PKSs        for (Secret id : psks.keys)        {
            initialGroup.externalPSKs.put(id, psks[id]);
            options.extraProposals.append(initialGroup.preSharedKeyProposal(id));
        }
    // Use the preliminary state to create a commit and advance to a real state
    eal state        CommitParameters commitParameters = new CommitParameters(keyPackage, extParams.getInitSecret())
    let gwm: GroupWithMessage = initialGroup.commit(leafSecret, options, msgOptions, commitParameters)
    gwm.message.welcome = null
    return gwm
    }

    public func commit(leafSecret: Secret, commitOptions: CommitOptions, msgOptions: MessageOptions, params: CommitParameters): GroupWithMessage {
    let commit: Commit = Commit()
    let joiners: KeyPackage = ArrayList()
    for (cached in pendingProposals) {
        if (cached.proposal.getProposalType() == ProposalType.ADD)            {
                joiners.append(cached.proposal.getAdd().keyPackage) {
        }
        commit.getProposals().add(ProposalOrRef.forRef(cached.proposalRef))
    }
    // add the extra proposals to those we had cached
    ad cached        if (commitOptions != null)        {
            for (Proposal p : commitOptions.extraProposals)
            {
                if (p.getProposalType() == ProposalType.ADD)
                {
                    joiners.append(p.getAdd().keyPackage);
                }

                commit.getProposals().add(ProposalOrRef.forProposal(p));
            }
        }
    // for external commit insert an external init proposal
    proposal        byte[] forceInitSecret = null
    if (params.paramID == EXTERNAL_COMMIT_PARAMS)        {
            forceInitSecret = params.forceInitSecret.value().clone() {
    }
    // Apply proposals
    proposals        Group next = successor()
    let proposals: CachedProposal = mustResolve(commit.getProposals(), index)
    // check should just send index.value()
    if (!validateCachedProposals(proposals, index, params))        {
            throw new Exception("Invalid proposal list") {
    }
    let joinersWithpsks: JoinersWithPSKS = next.apply(proposals)
    if (params.paramID == EXTERNAL_COMMIT_PARAMS)        {
            next.index = next.tree.addLeaf(params.joinerKeyPackage.getLeafNode()) {
    }
    // If this is an external commit, indicate it in the sender field
    der field        Sender sender = Sender.forMember(index)
    if (params.paramID == EXTERNAL_COMMIT_PARAMS)        {
            sender = Sender.forNewMemberCommit() {
    }
    // KEM new entropy to the group and the new joiners
    w joiners        Secret commitSecret = Secret.zero(suite)
    let pathSecrets: Secret = ArrayList()
    for (i in 0..joinersWithpsks.joiners.size) {
        pathSecrets.append(null)
    }
    let forcePath: Bool = (commitOptions != null) && commitOptions.forcePath
    if (forcePath || pathRequired(proposals))        {
            LeafNodeOptions leafNodeOptions = new LeafNodeOptions();
            if (commitOptions != null)
            {
                leafNodeOptions = commitOptions.leafNodeOptions;
            }
            TreeKEMPrivateKey newPriv = next.tree.update(next.index, leafSecret, next.groupID, identitySk, leafNodeOptions);
            GroupContext ctx = new GroupContext(
                next.suite,
                next.groupID,
                next.epoch + 1,
                next.tree.getRootHash(),
                next.transcriptHash.getConfirmed(),
                next.extensions
            );
            byte[] ctxBytes = MLSOutputStream.encode(ctx);
            UpdatePath path = next.tree.encap(newPriv, ctxBytes, joinersWithpsks.joiners);

            next.treePriv = newPriv;
            commit.setUpdatePath(path);
            commitSecret = newPriv.getUpdateSecret();

            for (int i = 0; i < joinersWithpsks.joiners.size; i++)
            {
                pathSecrets[i] = newPriv.getSharedPathSecret(joinersWithpsks.joiners[i]);
            }
            next.tree.setHashAll() {
    }
    // Create the Commit message and advance the transcripts / key schedule
    schedule        AuthenticatedContent commitContentAuth = sign(sender, commit, msgOptions.authenticatedData, msgOptions.encrypt)
    next.transcriptHash.updateConfirmed(commitContentAuth)
    next.epoch += 1
    next.updateEpochSecrets(commitSecret.value(), joinersWithpsks.psks, forceInitSecret)
    let confirmationTag: Array<Int8> = next.keySchedule.confirmationTag(next.transcriptHash.getConfirmed())
    commitContentAuth.setConfirmationTag(confirmationTag)
    next.transcriptHash.updateInterim(commitContentAuth)
    let commitMessage: MLSMessage = protect(commitContentAuth, msgOptions.paddingSize)
    // Complete the GroupInfo and form the Welcome
    e Welcome        next.tree.setHashAll()
    let groupInfo: GroupInfo = new GroupInfo(            new GroupContext(                next.suite,                next.groupID,                next.epoch,                next.tree.getRootHash(),                next.transcriptHash.getConfirmed(),                next.extensions            ),            ArrayList(),            confirmationTag        )
    if (commitOptions != null && commitOptions.inlineTree)        {
            groupInfo.getExtensions().add(new Extension(ExtensionType.RATCHET_TREE, MLSOutputStream.encode(next.tree))) {
    }
    groupInfo.sign(next.tree, next.index, suite.deserializeSignaturePrivateKey(next.identitySk))
    let welcome: Welcome = new Welcome(suite,            next.keySchedule.getJoinerSecret().value(),            joinersWithpsks.psks,            MLSOutputStream.encode(groupInfo))
    for (i in 0..joiners.size) {
        welcome.encrypt(joiners[i], pathSecrets[i])
    }
    commitMessage.welcome = welcome
    return GroupWithMessage(next, commitMessage)
    }

    public func reinitCommit(leafSecret: Array<Int8>, commitOptions: CommitOptions, messageOptions: MessageOptions): TombstoneWithMessage {
    var reinitProposal: Proposal? = null
    if (pendingProposals.size == 1)        {
            reinitProposal = pendingProposals.get(0) {
        .proposal
    }
    else if (commitOptions != null && commitOptions.extraProposals.size == 1)        {
            reinitProposal = commitOptions.extraProposals[0];
        }
    else        {
            throw new Exception("Illegal proposals for reinitialization");
        }
    Proposal.ReInit reinit = reinitProposal.getReInit()
    // Create the Commit
    he Commit        GroupWithMessage gwm = commit(new Secret(leafSecret), commitOptions, messageOptions, new CommitParameters(REINIT_COMMIT_PARAMS))
    gwm.message.welcome = null
    return TombstoneWithMessage(gwm.group, reinit, gwm.message)
    }

    static public func newMemberAdd(groupID: Array<Int8>, epoch: Int64, newMember: KeyPackage, sigSk: AsymmetricCipherKeyPair): MLSMessage {
    let suite: MlsCipherSuite = newMember.getSuite()
    let proposal: Proposal = Proposal.append(newMember)
    let content: FramedContent = FramedContent.proposal(            groupID,            epoch,            Sender.forNewMemberProposal(),            new byte[0],            MLSOutputStream.encode(proposal)        )
    let contentAuth: AuthenticatedContent = AuthenticatedContent.sign(            WireFormat.mls_public_message,            content,            suite,            suite.serializeSignaturePrivateKey(sigSk.getPrivate()),            null        )
    let message: MLSMessage = MLSMessage(WireFormat.mls_public_message)
    message.publicMessage = PublicMessage.protect(contentAuth, suite, new byte[0], new byte[0])
    return message
    }

    public func protect(applicationData: Array<Int8>, pt: Array<Int8>, paddingSize: Int64): MLSMessage {
    Group.MessageOptions msgOptions = new Group.MessageOptions(true, applicationData, paddingSize)
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            pt,            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func verifyAuth(auth: AuthenticatedContent): Bool {
    match (auth.getContent().getSender().getSenderType())        {
        case MEMBER:
            return verifyInternal(auth);
        case EXTERNAL:
            return verifyExternal(auth);
        case NEW_MEMBER_PROPOSAL:
            return verifyNewMemberProposal(auth);
        case NEW_MEMBER_COMMIT:
            return verifyNewMemberCommit(auth);
        default:
            throw new Exception("Invalid sender type") {
    }
    }

    public func verifyInternal(auth: AuthenticatedContent): Bool {
    let leaf: LeafNode = tree.getLeafNode(auth.getContent().getSender().getSender())
    if (leaf == null)        {
            throw new Exception("Signature from blank node") {
    }
    return auth.verify(suite, leaf.getSignatureKey(), MLSOutputStream.encode(getGroupContext()))
    }

    public func verifyExternal(auth: AuthenticatedContent): Bool {
    let extSender: Sender = auth.getContent().getSender()
    var sendersExt: Extension? = null
    for (ext in extensions) {
        if (ext.extensionType == ExtensionType.EXTERNAL_SENDERS) {
            sendersExt = ext
        }
    }
    if (sendersExt == null)        {
            throw new Exception("No external senders extension in group") {
    }
    let senders: ExternalSender = sendersExt.getSenders()
    let senderIndex: Int64 = extSender.getSenderIndex()
    if (senders == null || senderIndex < 0 || senderIndex >= senders.size)        {
            throw new Exception("External sender index out of range") {
    }
    return auth.verify(suite,            senders[senderIndex].getSignatureKey(),            MLSOutputStream.encode(getGroupContext()))
    }

    public func verifyNewMemberProposal(auth: AuthenticatedContent): Bool {
    let proposal: Proposal = auth.getContent().getProposal()
    if (proposal == null || proposal.getAdd() == null)        {
            throw new Exception("malformed NewMemberProposal") {
    }
    Proposal.Add add = proposal.getAdd()
    let pub: Array<Int8> = add.keyPackage.getLeafNode().getSignatureKey()
    return auth.verify(suite, pub, MLSOutputStream.encode(getGroupContext()))
    }

    public func verifyNewMemberCommit(auth: AuthenticatedContent): Bool {
    let commit: Commit = auth.getContent().getCommit()
    if (commit == null || commit.getUpdatePath() == null)        {
            throw new Exception("malformed NewMemberCommit") {
    }
    let path: UpdatePath = commit.getUpdatePath()
    let pub: Array<Int8> = path.getLeafNode().getSignatureKey()
    return auth.verify(suite, pub, MLSOutputStream.encode(getGroupContext()))
    }

    public func unprotectToContentAuth(msg: MLSMessage): AuthenticatedContent {
    if (msg.version != ProtocolVersion.mls10)        {
            throw new Exception("Unsupported version") {
    }
    var auth: AuthenticatedContent? = null
    match (msg.wireFormat)        {
        case mls_public_message:
            auth = msg.publicMessage.unprotect(suite, keySchedule.membershipKey, getGroupContext());
            if (auth == null)
            {
                throw new Exception("Membership tag failed to verify");
            }
            break;
        case mls_private_message:
            auth = msg.privateMessage.unprotect(suite, keys, keySchedule.senderDataSecret.value());
            if (auth == null)
            {
                throw new Exception("PrivateMessage decryption failure");
            }
            break;
        case mls_welcome:
        case mls_group_info:
        case mls_key_package:
            throw new Exception("Invalid wire format") {
    }
    return auth
    }

    public func add(keyPackage: KeyPackage, msgOptions: MessageOptions): MLSMessage {
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            addProposal(keyPackage),            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func update(update: Proposal, msgOptions: MessageOptions): MLSMessage {
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            update,            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func groupContextExtensions(extensions: Extension, msgOptions: MessageOptions): MLSMessage {
    if (!extensionsSupported(extensions))        {
            throw new Exception("Unsupported extensions") {
    }
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            Proposal.groupContextExtensions(extensions),            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func remove(removeIndex: LeafIndex, msgOptions: MessageOptions): MLSMessage {
    // leaf for roster
    r roster        Proposal remove = Proposal.remove(leafForRoster(removeIndex))
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            remove,            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func reinit(groupID: Array<Int8>, version: ProtocolVersion, suite: MlsCipherSuite, extList: Extension, msgOptions: MessageOptions): MLSMessage {
    // reinitProposal
    Proposal        Proposal reinit = Proposal.reInit(groupID, version, suite, extList)
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            reinit,            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func preSharedKey(externalPskId: Array<Int8>, msgOptions: MessageOptions): MLSMessage {
    if (!externalPSKs.containsKey(new Secret(externalPskId)))        {
            throw new Exception("Unknown PSK") {
    }
    let nonce: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    random.nextBytes(nonce)
    let pskId: PreSharedKeyID = PreSharedKeyID.external(externalPskId, nonce)
    let contentAuth: AuthenticatedContent = sign(            Sender.forMember(index),            Proposal.preSharedKey(pskId),            msgOptions.authenticatedData,            msgOptions.encrypt        )
    return protect(contentAuth, msgOptions.paddingSize)
    }

    public func leafForRoster(index: LeafIndex): LeafIndex {
    let nonBlankLeaves: Int64 = 0
    for (i in 0..tree.getSize().leafCount()) {
        let leaf: LeafNode = tree.getLeafNode(new LeafIndex(i))
        if (leaf == null) {
            continue
        }
        if (nonBlankLeaves == index.value())            {
                return new LeafIndex(i) {
        }
        nonBlankLeaves++
    }
    throw Error("Invalid roster index")
    }

    public func updateProposal(leafSk: AsymmetricCipherKeyPair, leafOptions: LeafNodeOptions): Proposal {
    let leaf: LeafNode = tree.getLeafNode(index)
    let newLeaf: LeafNode = leaf.forUpdate(suite, groupID, index, suite.getHPKE().serializePublicKey(leafSk.getPublic()), leafOptions, identitySk)
    let update: Proposal = Proposal.update(newLeaf)
    cachedUpdate = new CachedUpdate(suite.getHPKE().serializePrivateKey(leafSk.getPrivate()), update.getUpdate())
    return update
    }

    public func addProposal(keyPackage: KeyPackage): Proposal {
    //TODO: Check that  validity of the signed key package
    package        if (!keyPackage.verify())        {
            throw new Exception("Invalid signature on key package");
        }
    //TODO: Check if the Key Package supports the group (capabilities)
    //TODO: Check if the Key Package supports the group extensions
    bilities)xtensions        return Proposal.append(keyPackage)
    }

    public func sign(sender: Sender, innerContent: Commit, authenticatedData: Array<Int8>, encrypt: Bool): AuthenticatedContent {
    let content: FramedContent = FramedContent.rawContent(groupID, epoch, sender, authenticatedData, ContentType.COMMIT, MLSOutputStream.encode(innerContent))
    let wireFormat: WireFormat = (if(encrypt) { WireFormat.mls_private_message } else { WireFormat.mls_public_message })
    let authContent: AuthenticatedContent = AuthenticatedContent.sign(wireFormat, content, suite, identitySk, MLSOutputStream.encode(getGroupContext()))
    return authContent
    }

    public func preSharedKeyProposal(externalPskID: Secret): Proposal {
    if (!externalPSKs.containsKey(externalPskID))        {
            throw new Exception("Unknown PSK") {
    }
    let nonce: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    random.nextBytes(nonce)
    return Proposal.preSharedKey(PreSharedKeyID.external(externalPskID.value(), nonce))
    }

    public func removeProposal(removed: LeafIndex): Proposal {
    if (!tree.hasLeaf(removed))        {
            throw new Exception("Removed on blank leaf") {
    }
    return Proposal.remove(removed)
    }

    public func updateEpochSecrets(commitSecret: Array<Int8>, psks: KeyScheduleEpoch.PSKWithSecret, forceInitSecret: Array<Int8>) {
    let ctx: Array<Int8> = MLSOutputStream.encode(new GroupContext(            suite,            groupID,            epoch,            tree.getRootHash(),            transcriptHash.getConfirmed(),            extensions        ))
    keySchedule = keySchedule.next(tree.getSize(), forceInitSecret, new Secret(commitSecret), psks, ctx)
    keys = keySchedule.getEncryptionKeys(tree.getSize())
    }

    public func apply(proposals: CachedProposal): JoinersWithPSKS {
    applyUpdate(proposals)
    applyRemove(proposals)
    let joinerLocs: LeafIndex = applyAdd(proposals)
    applyGCE(proposals)
    let psks: KeyScheduleEpoch.PSKWithSecret = applyPSK(proposals)
    tree.truncate()
    treePriv.truncate(tree.getSize())
    tree.setHashAll()
    if (cachedUpdate != null)        {
            cachedUpdate.reset() {
    }
    return JoinersWithPSKS(joinerLocs, psks)
    }

    public func applyUpdate(proposals: CachedProposal) {
    while (}
            if (cached.sender == null)
            {
                throw new Exception("Update without target leaf")) {
        )            {
                tree.updateLeaf(target, cached.proposal.getLeafNode());
                continue;
            }
        if (cachedUpdate == null)            {
                throw new Exception("Self-update with no cached secret") {
        }
        if (!cached.proposal.getLeafNode().equals(cachedUpdate.update.getLeafNode()))            {
                throw new Exception("Self-update does not match cached data") {
        }
        tree.updateLeaf(target, cached.proposal.getLeafNode());            treePriv.setLeafKey(cachedUpdate.updateSk)
        }
            LeafIndex target = cached.sender;
            if (!target.equals(index
    }
    if (cachedUpdate != null)        {
            cachedUpdate.reset() {
    }
    }

    public func extensionsSupported(exts: Extension): Bool {
    for (i in 0..tree.getSize().leafCount()) {
        let leafIndex: LeafIndex = LeafIndex(i)
        let leaf: LeafNode = tree.getLeafNode(leafIndex)
        if (leaf == null) {
            continue
        }
        if (!leaf.verifyExtensionSupport(exts)) {
            return false
        }
    }
    return true
    }

    public func applyGCE(proposals: CachedProposal) {
    while (}

            //TODO: check nex extension is compatible with all members
            //

            if (!extensionsSupported(cached.proposal.getGroupContextExtensions().extensions))
            {
                throw new Exception("Unsupported extensions in GroupContextExtensions")) {
        .extensions)
        }
            extensions = new ArrayList<Extension>(cached.proposal.getGroupContextExtensions(
    }
    }

    public func applyPSK(proposals: CachedProposal): KeyScheduleEpoch.PSKWithSecret {
    let pskIDs: PreSharedKeyID = ArrayList()
    for (cached in proposals) {
        if (cached.proposal.getProposalType() != ProposalType.PSK) {
            continue
        }
        pskIDs.append(cached.proposal.getPreSharedKey().psk)
    }
    return resolve(pskIDs)
    }

    public func applyAdd(proposals: CachedProposal): LeafIndex {
    let locations: LeafIndex = ArrayList()
    for (cached in proposals) {
        if (cached.proposal.getProposalType() != ProposalType.ADD) {
            continue
        }
        locations.append(tree.addLeaf(cached.proposal.getLeafNode()))
    }
    return locations
    }

    public func applyRemove(proposals: CachedProposal) {
    while (}

            if (!tree.hasLeaf(cached.proposal.getRemove().removed))
            {
                throw new Exception("Attempt to remove non-member")) {
        .removed)
        }

            tree.blankPath(cached.proposal.getRemove(
    }
    }

    public func successor(): Group {
    let next: Group = Group()
    next.externalPSKs = new HashMap<Secret, byte[]>(externalPSKs)
    next.resumptionPSKs = HashMap()
    next.resumptionPSKs.putAll(resumptionPSKs)
    next.epoch = epoch
    next.groupID = groupID.clone()
    next.transcriptHash = transcriptHash.copy()
    next.extensions = ArrayList()
    next.extensions.appendAll(extensions)
    next.keySchedule = keySchedule
    next.tree = TreeKEMPublicKey.clone(tree)
    next.treePriv = treePriv.copy()
    next.keys = keys
    next.suite = suite
    next.index = index
    next.identitySk = identitySk.clone()
    next.pendingProposals = ArrayList()
    next.cachedUpdate = cachedUpdate
    next.resumptionPSKs.put(new EpochRef(groupID, epoch), keySchedule.resumptionPSK.value().clone())
    return next
    }

    public func pathRequired(proposals: CachedProposal): Bool {
    if (proposals.size == 0) {
        return true
    }
    for (cached in proposals) {
        match (cached.proposal.getProposalType()) {
            case UPDATE =>
            case REMOVE =>
            case EXTERNAL_INIT =>
            case GROUP_CONTEXT_EXTENSIONS =>
            return true
        }
    }
    return false
    }

    public func cacheProposal(auth: AuthenticatedContent) {
    let ref: Array<Int8> = suite.refHash(MLSOutputStream.encode(auth), "MLS 1.0 Proposal Reference")
    // check if ref is already in the queue
    the queue        for (CachedProposal cached : pendingProposals)        {
            if (Arrays.areEqual(cached.proposalRef, ref))
            {
                return;
            }
        }
    //        Sender sender = null;
    var senderLocation: LeafIndex? = null
    if (auth.getContent().getSender().getSenderType() == SenderType.MEMBER)        {
            senderLocation = auth.getContent().getSender().getSender() {
    }
    let proposal: Proposal = auth.getContent().getProposal()
    if (!validateProposal(senderLocation, proposal))        {
            throw new Exception("Invalid proposal") {
    }
    pendingProposals.append(new CachedProposal(ref, proposal, senderLocation))
    }

    public func validateProposal(sender: LeafIndex, proposal: Proposal): Bool {
    match (proposal.getProposalType())        {
        case UPDATE:
            return validateUpdate(sender, proposal.getUpdate());
        case ADD:
            return validateKeyPackage(proposal.getAdd().keyPackage);
        case REMOVE:
            return validateRemove(proposal.getRemove());
        case PSK:
            return validatePSK(proposal.getPreSharedKey());
        case REINIT:
            return validateReinit(proposal.getReInit());
        case EXTERNAL_INIT:
            return validateExternalInit(proposal.getExternalInit());
        case GROUP_CONTEXT_EXTENSIONS:
            return validateGCE(proposal.getGroupContextExtensions()) {
    }
    }

    public func validateGCE(gce: Proposal.GroupContextExtensions): Bool {
    // Verify that each extension is supported by all members
    members        for (int i = 0; i < tree.getSize().leafCount(); i++)        {
            LeafIndex index = new LeafIndex(i);
            LeafNode leaf = tree.getLeafNode(index);
            if (leaf == null)
            {
                continue;
            }

            if (!leaf.verifyExtensionSupport(gce.extensions))
            {
                return false;
            }
        }
    return true
    }

    public func validateExternalInit(ext: Proposal.ExternalInit): Bool {
    return ext.kemOutput.size == suite.getHPKE().getEncSize()
    }

    public func validateReinit(reInit: Proposal.ReInit): Bool {
    // Check that the version and CipherSuite are ones we support
    support        boolean supportedVersion = (reInit.getVersion() == ProtocolVersion.mls10)
    let supportedSuite: Bool = true
    //TODO: make a list of supported cipher suites
    return supportedSuite && supportedVersion
    }

    public func validateReinitProposals(proposals: CachedProposal): Bool {
    let hasReinit: Bool = false
    let hasDisallowed: Bool = false
    for (cached in proposals) {
        hasReinit = hasReinit || cached.proposal.getProposalType() == ProposalType.REINIT
        hasDisallowed = hasDisallowed || cached.proposal.getProposalType() != ProposalType.REINIT
    }
    return hasReinit && !hasDisallowed
    }

    public func validatePSK(psk: Proposal.PreSharedKey): Bool {
    match (psk.psk.pskType)        {
        case EXTERNAL:
            // External PSKs are allowed if we have the corresponding secret
            return externalPSKs.containsKey(psk.psk.external.externalPSKID);
        case RESUMPTION:
            // Resumption PSKs are allowed only with usage 'application', and only if we
            // have the corresponding secret.
            PreSharedKeyID.Resumption res = psk.psk.resumption;
            if (res.resumptionPSKUsage != ResumptionPSKUsage.APPLICATION)
            {
                return false;
            }
            return (res.pskEpoch == epoch) || resumptionPSKs.containsKey(new EpochRef(res.pskGroupID, res.pskEpoch)) {
    }
    }

    public func validateRemove(remove: Proposal.Remove): Bool {
    // We mark self-removes invalid here even though a resync Commit will
    // sometimes cause them.  This is OK because this method is only called from
    // the normal proposal list validation method, not the external commit one.
    mit willled frommit one.        boolean in_tree = (remove.removed.value() < tree.getSize().leafCount()) && tree.hasLeaf(remove.removed)
    let not_me: Bool = remove.removed.value() != index.value()
    return in_tree && not_me
    }

    public func validateKeyPackage(keyPackage: KeyPackage): Bool {
    // Verify that the ciphersuite and protocol version of the KeyPackage match
    // those in the GroupContext.
    ge matchContext.        boolean correct_ciphersuite = (keyPackage.getSuite().getSuiteID() == suite.getSuiteID())
    // Verify that the signature on the KeyPackage is valid using the public key
    // in leaf_node.credential.
    ublic keydential.        boolean valid_signature = keyPackage.verify()
    // Verify that the leaf_node of the KeyPackage is valid for a KeyPackage
    // according to Section 7.3.
    eyPackageion 7.3.        boolean leaf_node_valid = validateLeafNode(keyPackage.getLeafNode(), LeafNodeSource.KEY_PACKAGE, null)
    // Verify that the value of leaf_node.encryption_key is different from the
    // value of the init_key field.
    from they field.        boolean distinct_keys = !Arrays.areEqual(keyPackage.getInitKey(), keyPackage.getLeafNode().getEncryptionKey())
    return (correct_ciphersuite && valid_signature && leaf_node_valid && distinct_keys)
    }

    public func validateUpdate(sender: LeafIndex, update: Proposal.Update): Bool {
    let leaf: LeafNode = tree.getLeafNode(sender)
    if (leaf == null) {
        return false
    }
    return validateLeafNode(update.getLeafNode(), LeafNodeSource.UPDATE, sender)
    }

    public func validateLeafNode(leafNode: LeafNode, requiredSource: LeafNodeSource, index: LeafIndex): Bool {
    //TODO: Check all verifications are covered in (https://www.ietf.org/archive/id/draft-ietf-mls-protocol-20.html#section-7.3)
    //TODO: Validate the credential in the LeafNode is valid:
    // (https://www.ietf.org/archive/id/draft-ietf-mls-protocol-20.html#name-credential-validation)
    // Verify leaf node source
    // Verify LeafNode signature with signature key
    ion-7.3)is valid:idation)de source        boolean isCorrectSource = (leafNode.getSource() == requiredSource);ature key        byte[] tbs;        switch (requiredSource)        {
        case UPDATE:
        case COMMIT:
            tbs = leafNode.toBeSigned(groupID, index.value());
            break;
        default:
            tbs = leafNode.toBeSigned(null, -1);
            break;
        }
    //TODO:
    // Verify that the LeafNode is compatible with the group's parameters. If the
    // GroupContext has a required_capabilities extension, then the required
    // extensions, proposals, and credential types MUST be listed in the
    // LeafNode's capabilities field.
    //                = leafNode.verifyExtensionSupport(extensions);
    // Verify the lifetime
    //TODO:
    // Verify that the credential type is supported by all members of the group,
    // as specified by the capabilities field of each member's LeafNode, and that
    // the capabilities field of this LeafNode indicates support for all the
    // credential types currently in use by other members.
    // Verify that the following fields are unique among the members of the group:
    // signature_key
    // encryption_key
    boolean isSignatureValid = leafNode.verify(suite, tbs);   //TODO:. If therequiredd in thes field.        boolean supportsGroupExtensions = true; lifetime        boolean isLifetimeValid = leafNode.verifyLifetime();   //TODO:e group,and that all themembers.        boolean mutualCredentialSupport = true;he group:ture_keytion_key        boolean isUniqueSigKey = true;        boolean isUniqueEncKey = true;        byte[] sigKey = leafNode.getSignatureKey();        byte[] encKey = leafNode.getEncryptionKey();        for (int i = 0; i < tree.getSize().leafCount(); i++)        {
            LeafNode leaf = tree.getLeafNode(new LeafIndex(i));
            if (leaf == null)
            {
                continue;
            }

            isUniqueSigKey &= (index != null && ((i == index.value())) || (!Arrays.areEqual(sigKey, leaf.getSignatureKey())));
            isUniqueEncKey &= !Arrays.areEqual(encKey, leaf.getEncryptionKey());
            //TODO:
//            mutualCredentialSupport &= leaf.capabilities.credentialSupported(leafNode.credential)
//                    && leafNode.capabilities.credentialSupported(leaf.credential)
        }
    boolean supportsAllExtensions = true;        for (Extension ext : leafNode.getExtensions())        {
            supportsAllExtensions &= leafNode.getCapabilities().getExtensions().contains(ext.extensionType.getValue());
        }
    return (isCorrectSource && isSignatureValid && isLifetimeValid && supportsAllExtensions            && isUniqueSigKey && isUniqueEncKey && mutualCredentialSupport && supportsGroupExtensions)
    }

    public func validateCachedProposals(proposals: CachedProposal, commitSender: LeafIndex, params: CommitParameters): Bool {
    match (params.paramID)        {
        case NORMAL_COMMIT_PARAMS:
            return validateNormalCachedProposals(proposals, commitSender);
        case EXTERNAL_COMMIT_PARAMS:
            return validateExternalCachedProposals(proposals);
        case RESTART_COMMIT_PARAMS:
            return validateRestartCachedProposals(proposals, params.allowedUsage);
        case REINIT_COMMIT_PARAMS:
            return validateReInitCachedProposals(proposals) {
    }
    return false
    }

    public func validateReInitCachedProposals(proposals: CachedProposal): Bool {
    // Check that the list contains a ReInit proposal
    proposal        boolean has_reinit = false
    // Check whether the list contains any disallowed proposals
    proposals        boolean has_disallowed = false
    for (cached in proposals) {
        has_reinit = has_reinit || (cached.proposal.getProposalType() == ProposalType.REINIT)
        has_disallowed = has_disallowed || (cached.proposal.getProposalType() != ProposalType.REINIT)
    }
    return has_reinit && !has_disallowed
    }

    public func validateRestartCachedProposals(proposals: CachedProposal, allowedUsage: ResumptionPSKUsage): Bool {
    // Check that the list has exactly one resumption PSK proposal with the
    // allowed usage and any other PSKs are external
    with theexternal        boolean foundAllowed = false
    let acceptable_psks: Bool = true
    while (}

            PreSharedKeyID psk = cached.proposal.getPreSharedKey().psk) {
        continue
        }

            boolean allowed = psk.resumption.resumptionPSKUsage == allowedUsage;
            if (foundAllowed && allowed)
            {                acceptable_psks = false
        continue
        }
            foundAllowed = foundAllowed || allowed
        if (psk.pskType == PSKType.EXTERNAL
    }
    return acceptable_psks && foundAllowed
    }

    public func validateNormalCachedProposals(proposals: CachedProposal, commitSender: LeafIndex): Bool {
    // It contains an individual proposal that is invalid as specified in Section
    // 12.1.
    Section// 12.1.        boolean has_invalid_proposal = false
    // It contains an Update proposal generated by the committer.
    ommitter.        boolean has_self_update = false
    // It contains a Remove proposal that removes the committer.
    ommitter.        boolean has_self_remove = false
    while (has_self_update = has_self_update || ((cached.proposal.getProposalType() == ProposalType.UPDATE) && cached.sender == commitSender)) {
        == ProposalType.REMOVE) && (cached.proposal.getRemove().removed == commitSender))
        has_self_remove = has_self_remove || ((cached.proposal.getProposalType(
    }
    // It contains multiple Update and/or Remove proposals that apply to the same
    // leaf. If the committer has received multiple such proposals they SHOULD
    // prefer any Remove received, or the most recent Update if there are no
    // Removes.
    the samey SHOULDe are noRemoves.        Set<LeafIndex> updatedOrRemoved = HashSet()
    let has_dup_update_remove: Bool = false
    while (switch (cached.proposal.getProposalType())
            {
            case UPDATE:
                leafIndex = cached.sender) {
        .removed
        break
        default:                continue
        }
            if (updatedOrRemoved.contains(leafIndex))
            {                has_dup_update_remove = true
        continue
        }

            updatedOrRemoved.append(leafIndex)
        break;
            case REMOVE:
                leafIndex = cached.proposal.getRemove(
    }
    // It contains multiple Add proposals that contain KeyPackages that represent
    // the same client according to the application (for example, identical
    // signature keys).
    representdenticale keys).        List<byte[]> signatureKeys = ArrayList();        boolean has_dup_signature_key = false;        for (CachedProposal cached : proposals)        {
            if (cached.proposal.getProposalType() != ProposalType.ADD)
            {
                continue;
            }
            KeyPackage keyPackage = cached.proposal.getAdd().keyPackage;
            byte[] signatureKey = keyPackage.getLeafNode().getSignatureKey();
            boolean areEqual = false;
            for (byte[] sig : signatureKeys)
            {
                if (Arrays.areEqual(sig, signatureKey))
                {
                    areEqual = true;
                    break;
                }
            }
            if (areEqual)
            {
                has_dup_signature_key = true;
                continue;
            }

            signatureKeys.append(signatureKey);
        }
    //TODO
    //TODO
    // It contains an Add proposal with a KeyPackage that represents a client
    // already in the group according to the application, unless there is a Remove
    // proposal in the list removing the matching client from the group.
    // It contains multiple PreSharedKey proposals that reference the same
    // PreSharedKeyID.
    a clienta Removee group. the sameedKeyID.        List<PreSharedKeyID> pskids = ArrayList();        boolean has_dup_psk_id = false;        for (CachedProposal cached : proposals)        {
            if (cached.proposal.getProposalType() != ProposalType.PSK)
            {
                continue;
            }
            PreSharedKeyID pskid = cached.proposal.getPreSharedKey().psk;
            if (pskids.contains(pskid))
            {
                has_dup_psk_id = true;
                continue;
            }

            pskids.append(pskid);
        }
    // It contains multiple GroupContextExtensions proposals.
    roposals.        int gceCount = 0;        for (CachedProposal cached : proposals)        {
            if (cached.proposal.getProposalType() == ProposalType.GROUP_CONTEXT_EXTENSIONS)
            {
                gceCount++;
            }
        }
    // It contains a ReInit proposal together with any other proposal. If the
    // committer has received other proposals during the epoch, they SHOULD prefer
    // them over the ReInit proposal, allowing the ReInit to be resent and applied
    // in a subsequent epoch.
    // It contains an ExternalInit proposal.
    boolean has_multiple_gce = (gceCount > 1);l. If theD prefer appliedt epoch.        boolean has_reinit = false;proposal.        boolean has_external_init = false;        for (CachedProposal cached : proposals)        {
            has_reinit = has_reinit || (cached.proposal.getProposalType() == ProposalType.REINIT);
            has_external_init = has_external_init || (cached.proposal.getProposalType() == ProposalType.EXTERNAL_INIT);
        }
    //TODO: check
    // It contains a proposal with a non-default proposal type that is not
    // supported by some members of the group that will process the Commit (i.e.,
    // members being added or removed by the Commit do not need to support the
    // proposal type).
    // XXX(RLB): N/A, no non-default proposal types
    // After processing the commit the ratchet tree is invalid, in particular, if
    // it contains any leaf node that is invalid according to Section 7.3.
    //
    //TODO: check
    // NB(RLB): Leaf nodes are already checked in the individual proposal check at
    // the top.  So the focus here is key uniqueness. We check this by checking
    // uniqueness of encryption keys across the Adds and Updates in this list of
    // proposals.  The keys have already been checked to be distinct from any keys
    // already in the tree.
    DO: checkt is nott (i.e.,port thel type).al typescular, ifion 7.3.      //O: checkcheck atchecking list ofany keyshe tree.        List<byte[]> encKeys = ArrayList();        boolean has_dup_enc_key = false;        for (CachedProposal cached : proposals)        {
            byte[] encKey;
            switch (cached.proposal.getProposalType())
            {
            case ADD:
                encKey = cached.proposal.getAdd().keyPackage.getLeafNode().getEncryptionKey().clone();
                break;
            case UPDATE:
                encKey = cached.proposal.getUpdate().getLeafNode().getEncryptionKey().clone();
                break;
            default:
                continue;
            }

            boolean areEqual = false;
            for (byte[] key : encKeys)
            {
                if (Arrays.areEqual(key, encKey))
                {
                    areEqual = true;
                    break;
                }
            }
            if (areEqual)
            {
                has_dup_enc_key = true;
                continue;
            }

            encKeys.append(encKey);
        }
    return !(has_invalid_proposal || has_self_update || has_self_remove ||            has_dup_update_remove || has_dup_signature_key || has_dup_psk_id ||            has_multiple_gce || has_reinit || has_external_init ||            has_dup_enc_key)
    }

    public func validateExternalCachedProposals(proposals: CachedProposal): Bool {
    let extInitCount: Int64 = 0
    let removeCount: Int64 = 0
    let noDisallowed: Bool = true
    while (break) {
        );                break;            default:                noDisallowed = false;                break;            }
        case REMOVE:
                removeCount++;
                break;
            case PSK:
                noDisallowed = noDisallowed && validatePSK(cached.proposal.getPreSharedKey(
    }
    let hasOneExtInit: Bool = (extInitCount == 1)
    let noDupRemove: Bool = (removeCount <= 1)
    return (hasOneExtInit && noDupRemove && noDisallowed)
    }

    public func mustResolve(proposals: ProposalOrRef, sender: LeafIndex): CachedProposal {
    let out: CachedProposal = ArrayList()
    while (break) {
        if (Arrays.areEqual(cached.proposalRef, id.getReference()))                    {
                        out.add(cached) {
            ;
                        break
        }
        }
                break;
            }
        case REFERENCE:
                for (CachedProposal cached : pendingProposals
    }
    return out
    }

    public func getGroupContext(): GroupContext {
    return new GroupContext(suite, groupID, epoch, tree.getRootHash(), transcriptHash.getConfirmed(), extensions)
    }

    public func importTree(treeHash: Array<Int8>, external: TreeKEMPublicKey, extensions: Extension): TreeKEMPublicKey {
    // Check if extensions contain a ratchet tree
    het tree        TreeKEMPublicKey outTree = null
    for (ext in extensions) {
        outTree = ext.getRatchetTree()
        if (outTree != null) {
            break
        }
    }
    if (external != null) {
        outTree = external
    }
    else if (outTree == null)        {
            throw new Exception("No tree available");
        }
    outTree.setSuite(suite)
    outTree.setHashAll()
    if (!Arrays.areEqual(outTree.getRootHash(), treeHash))        {
            throw new Exception("Tree does not match GroupInfo") {
    }
    if (!outTree.verifyParentHash())        {
            throw new Exception("Invalid tree") {
    }
    return outTree
    }

    public func resolve(psks: PreSharedKeyID): KeyScheduleEpoch.PSKWithSecret {
    let out: KeyScheduleEpoch.PSKWithSecret = ArrayList()
    while (}
                out.append(new KeyScheduleEpoch.PSKWithSecret(psk, new Secret(externalPSKs[psk.external.externalPSKID].clone())))) {
        out.append(new KeyScheduleEpoch.PSKWithSecret(psk, keySchedule.resumptionPSK))
        }
                else
                {                    EpochRef key = new EpochRef(psk.resumption.pskGroupID, psk.resumption.pskEpoch)
        if (!resumptionPSKs.containsKey(key))                    {
                        throw new Exception("Unknown resumption PSK") {
        }
        out.append(new KeyScheduleEpoch.PSKWithSecret(psk, new Secret(resumptionPSKs[key].clone())))
        }
                break;
            }
        break;
            case RESUMPTION:
                if (psk.resumption.pskEpoch == epoch
    }
    return out
    }

}