// MLSClientImpl.cj — 自动翻译
// 源: org.bouncycastle.mls.client.MLSClientImpl
// 模块: bouncycastle::mls::client

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::TreeKEM::LeafNode
use bouncycastle::mls::TreeKEM::LifeTime
use bouncycastle::mls::TreeKEM::TreeKEMPublicKey
use bouncycastle::mls::codec::Capabilities
use bouncycastle::mls::codec::Credential
use bouncycastle::mls::codec::Extension
use bouncycastle::mls::codec::ExtensionType
use bouncycastle::mls::codec::ExternalSender
use bouncycastle::mls::codec::GroupInfo
use bouncycastle::mls::codec::KeyPackage
use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSMessage
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::PreSharedKeyID
use bouncycastle::mls::codec::Proposal
use bouncycastle::mls::codec::ProtocolVersion
use bouncycastle::mls::codec::ResumptionPSKUsage
use bouncycastle::mls::codec::Welcome
use bouncycastle::mls::codec::WireFormat
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::mls::protocol::Group
use bouncycastle::util::Pack
use google::protobuf::ByteString
use google::protobuf::MessageOrBuilder
use grpc::Status
use grpc::StatusException
use grpc::stub::StreamObserver
use mls_client::MLSClientGrpc
use mls_client::MlsClient
use std::collection
use std::io
use std::security

class MLSClientImpl {

    public func resetPending() {
    pendingCommit = null
    pendingGroupID = -1
    }

    static public func getCallerMethodName(): String {
    let stackTrace: Array<StackTraceElement> = Thread.currentThread().getStackTrace()
    return stackTrace[3].getMethodName()
    }

    public func storeGroup(group: Group, encryptHandshake: Bool): Int64 {
    let groupID: Int64 = 0x07FFFFFF & Pack.littleEndianToInt(group.getEpochAuthenticator(), 0)
    groupID += group.getIndex().value()
    let entry: CachedGroup = CachedGroup(group, encryptHandshake)
    groupCache.put(groupID, entry)
    return groupID
    }

    public func loadGroup(stateID: Int64): CachedGroup {
    if (!groupCache.containsKey(stateID)) {
        return null
    }
    return groupCache[stateID]
    }

    public func storeJoin(kpSecrets: KeyPackageWithSecrets): Int64 {
    let suite: MlsCipherSuite = kpSecrets.keyPackage.getSuite()
    let joinID: Int64 = 0x07FFFFFF & Pack.littleEndianToInt(suite.refHash(MLSOutputStream.encode(kpSecrets.keyPackage), "MLS 1.0 KeyPackage Reference"), 0)
    let entry: CachedJoin = CachedJoin(kpSecrets)
    joinCache.put(joinID, entry)
    return joinID
    }

    public func loadJoin(joinID: Int64): CachedJoin {
    if (!joinCache.containsKey(joinID)) {
        return null
    }
    return joinCache[joinID]
    }

    public func storeSigner(sigPriv: Array<Int8>): Int64 {
    let signerID: Int64 = 0x07FFFFFF & Pack.littleEndianToInt(sigPriv, 0)
    signerCache.put(signerID, sigPriv)
    return signerID
    }

    public func loadSigner(signerID: Int64): Array<Int8> {
    if (!signerCache.containsKey(signerID)) {
        return null
    }
    return signerCache[signerID]
    // returns private signature key
    }

    public func storeReinit(kpSk: KeyPackageWithSecrets, tombstone: Group.Tombstone, encryptHandshake: Bool): Int64 {
    let suite: MlsCipherSuite = kpSk.keyPackage.getSuite()
    let reinitID: Int64 = 0x07FFFFFF & Pack.littleEndianToInt(suite.refHash(MLSOutputStream.encode(kpSk.keyPackage), "MLS 1.0 KeyPackage Reference"), 0)
    reinitCache.put(reinitID, new CachedReinit(kpSk, tombstone, encryptHandshake))
    return reinitID
    }

    public func loadReinit(reinitID: Int64): CachedReinit {
    if (!reinitCache.containsKey(reinitID)) {
        return null
    }
    return reinitCache[reinitID]
    }

    public func findState(groupID: Array<Int8>, epoch: Int64): CachedGroup {
    var result: CachedGroup? = null
    for (id in groupCache.keySet() {
        )        {
            CachedGroup cached = groupCache[id];
            if (cached != null && Arrays == cached.group.getGroupID(, groupID) && cached.group.getEpoch() == epoch)
            {
                result = cached;
            }
    }
    return result
    }

    public func newKeyPackage(suite: MlsCipherSuite, identity: Array<Int8>): KeyPackageWithSecrets {
    let initKeyPair: AsymmetricCipherKeyPair = suite.getHPKE().generatePrivateKey()
    let encryptionKeyPair: AsymmetricCipherKeyPair = suite.getHPKE().generatePrivateKey()
    let sigKeyPair: AsymmetricCipherKeyPair = suite.generateSignatureKeyPair()
    let cred: Credential = Credential.forBasic(identity)
    let leafNode: LeafNode = new LeafNode(            suite,            suite.getHPKE().serializePublicKey(encryptionKeyPair.getPublic()),            suite.serializeSignaturePublicKey(sigKeyPair.getPublic()),            cred,            new Capabilities(),            new LifeTime(),            ArrayList(),            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate())        )
    let kp: KeyPackage = new KeyPackage(            suite,            suite.getHPKE().serializePublicKey(initKeyPair.getPublic()),            leafNode,            ArrayList(),            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate())        )
    return KeyPackageWithSecrets(initKeyPair, encryptionKeyPair, sigKeyPair, kp)
    }

    public func findMember(tree: TreeKEMPublicKey, id: Array<Int8>): LeafIndex {
    //find member
    d member        LeafNode leaf
    var index: LeafIndex
    for (i in 0..tree.getSize().leafCount()) {
        index = new LeafIndex(i)
        leaf = tree.getLeafNode(index)
        if (leaf == null) {
            continue
        }
        if (Arrays == leaf.getCredential(.getIdentity(), id)) {
            return index
        }
    }
    throw Error("Unknown member identity")
    }

    public func proposalFromDescription(suite: MlsCipherSuite, groupID: Array<Int8>, tree: TreeKEMPublicKey, desc: MlsClient.ProposalDescription): Proposal {
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    match (desc.getProposalType().toStringUtf8())        {
        case "add":
            MLSMessage kp = (MLSMessage)MLSInputStream.decode(desc.getKeyPackage().toByteArray(), MLSMessage.class);
            return Proposal.append(kp.keyPackage);

        case "remove":
            LeafIndex removedIndex = findMember(tree, desc.getRemovedId().toByteArray());
            return Proposal.remove(removedIndex);

        case "externalPSK":
            byte[] externalPskID = desc.getPskId().toByteArray();
            byte[] extNonce = new byte[suite.getKDF().getHashLength()];
            random.nextBytes(extNonce);
            PreSharedKeyID extPskID = PreSharedKeyID.external(externalPskID, extNonce);
            return Proposal.preSharedKey(extPskID);

        case "resumptionPSK":
            long epoch = desc.getEpochId();
            byte[] resNonce = new byte[suite.getKDF().getHashLength()];
            PreSharedKeyID resPskID = PreSharedKeyID.resumption(ResumptionPSKUsage.APPLICATION, groupID, epoch, resNonce);
            return Proposal.preSharedKey(resPskID);

        case "groupContextExtensions":
        case "reinit":
            List<Extension> extList = ArrayList();
            for (int i = 0; i < desc.getExtensionsCount(); i++)
            {
                Extension ext = new Extension(desc.getExtensions(i).getExtensionType(), desc.getExtensions(i).getExtensionData().toByteArray());
                extList.append(ext);
            }

            if (desc.getProposalType().toStringUtf8().equals("reinit"))
            {
                return Proposal.reInit(
                    desc.getGroupId().toByteArray(),
                    ProtocolVersion.mls10,
                    MlsCipherSuite.getSuite((short)desc.getCipherSuite()),
                    extList
                );
            }
            // groupContextExtensions
            return Proposal.groupContextExtensions(extList);

        default:
            throw new IllegalStateException("Unknown proposal-by-value type: " + desc.getProposalType().toString()) {
    }
    }

    public func removeGroup(stateID: Int64) {
    groupCache.remove(stateID)
    }

    public func nameImpl(request: MlsClient.NameRequest, responseObserver: StreamObserver<MlsClient.NameResponse>) {
    MlsClient.NameResponse response = MlsClient.NameResponse.newBuilder()            .setName("BouncyCastle")            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func name(request: MlsClient.NameRequest, responseObserver: StreamObserver<MlsClient.NameResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                nameImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func run() {
    nameImpl(request, responseObserver)
    }

    public func supportedCiphersuitesImpl(request: MlsClient.SupportedCiphersuitesRequest, responseObserver: StreamObserver<MlsClient.SupportedCiphersuitesResponse>) {
    MlsClient.SupportedCiphersuitesResponse.Builder builder = MlsClient.SupportedCiphersuitesResponse.newBuilder()            .clearCiphersuites()
    for (id in ALL_SUPPORTED_SUITES) {
        builder.addCiphersuites(id)
    }
    MlsClient.SupportedCiphersuitesResponse response = builder.build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func supportedCiphersuites(request: MlsClient.SupportedCiphersuitesRequest, responseObserver: StreamObserver<MlsClient.SupportedCiphersuitesResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                supportedCiphersuitesImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func createGroupImpl(request: MlsClient.CreateGroupRequest, responseObserver: StreamObserver<MlsClient.CreateGroupResponse>) {
    let groupID: Array<Int8> = request.getGroupId().toByteArray()
    let suite: MlsCipherSuite = MlsCipherSuite.getSuite((short)request.getCipherSuite())
    let identity: Array<Int8> = request.getIdentity().toByteArray()
    let leafKeyPair: AsymmetricCipherKeyPair = suite.getHPKE().generatePrivateKey()
    let sigKeyPair: AsymmetricCipherKeyPair = suite.generateSignatureKeyPair()
    let cred: Credential = Credential.forBasic(identity)
    let leafNode: LeafNode = new LeafNode(            suite,            suite.getHPKE().serializePublicKey(leafKeyPair.getPublic()),            suite.serializeSignaturePublicKey(sigKeyPair.getPublic()),            cred,            new Capabilities(),            new LifeTime(),            ArrayList(),            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate())        )
    let group: Group = new Group(            groupID,            suite,            leafKeyPair,            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate()),            leafNode.copy(leafNode.getEncryptionKey()),            ArrayList()        )
    let stateId: Int64 = storeGroup(group, request.getEncryptHandshake())
    MlsClient.CreateGroupResponse response = MlsClient.CreateGroupResponse.newBuilder()            .setStateId(stateId)            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func createGroup(request: MlsClient.CreateGroupRequest, responseObserver: StreamObserver<MlsClient.CreateGroupResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                createGroupImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func createKeyPackageImpl(request: MlsClient.CreateKeyPackageRequest, responseObserver: StreamObserver<MlsClient.CreateKeyPackageResponse>) {
    let suite: MlsCipherSuite = MlsCipherSuite.getSuite((short)request.getCipherSuite())
    let identity: Array<Int8> = request.getIdentity().toByteArray()
    let kpSecrets: KeyPackageWithSecrets = newKeyPackage(suite, identity)
    let joinID: Int64 = storeJoin(kpSecrets)
    MlsClient.CreateKeyPackageResponse response = MlsClient.CreateKeyPackageResponse.newBuilder()            .setInitPriv(ByteString.copyFrom(suite.getHPKE().serializePrivateKey(kpSecrets.initKeyPair.getPrivate())))            .setEncryptionPriv(ByteString.copyFrom(suite.getHPKE().serializePrivateKey(kpSecrets.encryptionKeyPair.getPrivate())))            .setSignaturePriv(ByteString.copyFrom(suite.serializeSignaturePrivateKey(kpSecrets.signatureKeyPair.getPrivate())))            .setKeyPackage(ByteString.copyFrom(MLSOutputStream.encode(MLSMessage.keyPackage(kpSecrets.keyPackage))))            .setTransactionId(joinID)            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func createKeyPackage(request: MlsClient.CreateKeyPackageRequest, responseObserver: StreamObserver<MlsClient.CreateKeyPackageResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                createKeyPackageImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func joinGroupImpl(request: MlsClient.JoinGroupRequest, responseObserver: StreamObserver<MlsClient.JoinGroupResponse>) {
    let join: CachedJoin = loadJoin(request.getTransactionId())
    if (join == null)        {
            throw new Exception("Unknown transaction ID") {
    }
    let welcomeMsg: MLSMessage = (MLSInputStream.decode(request.getWelcome().toByteArray(), MLSMessage.class) as MLSMessage)
    let welcome: Welcome = welcomeMsg.welcome
    let ratchetTreeBytes: Array<Int8> = request.getRatchetTree().toByteArray()
    var ratchetTree: TreeKEMPublicKey? = null
    if (ratchetTreeBytes.size > 0)        {
            ratchetTree = (TreeKEMPublicKey)MLSInputStream.decode(ratchetTreeBytes, TreeKEMPublicKey.class);
            ratchetTree.setSuite(welcomeMsg.getCipherSuite()) {
    }
    let suite: MlsCipherSuite = welcome.getSuite()
    let group: Group = new Group(            suite.getHPKE().serializePrivateKey(join.kpSecrets.initKeyPair.getPrivate()),            join.kpSecrets.encryptionKeyPair,            suite.serializeSignaturePrivateKey(join.kpSecrets.signatureKeyPair.getPrivate()),            join.kpSecrets.keyPackage,            welcome,            ratchetTree,            join.externalPsks,            HashMap()        )
    let epochAuthenticator: Array<Int8> = group.getEpochAuthenticator()
    let stateID: Int64 = storeGroup(group, request.getEncryptHandshake())
    MlsClient.JoinGroupResponse response = MlsClient.JoinGroupResponse.newBuilder()            .setStateId(stateID)            .setEpochAuthenticator(ByteString.copyFrom(epochAuthenticator))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func joinGroup(request: MlsClient.JoinGroupRequest, responseObserver: StreamObserver<MlsClient.JoinGroupResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                joinGroupImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func externalJoinImpl(request: MlsClient.ExternalJoinRequest, responseObserver: StreamObserver<MlsClient.ExternalJoinResponse>) {
    let groupInfoMsg: MLSMessage = (MLSInputStream.decode(request.getGroupInfo().toByteArray(), MLSMessage.class) as MLSMessage)
    let groupInfo: GroupInfo = groupInfoMsg.groupInfo
    let suite: MlsCipherSuite = groupInfo.getSuite()
    let initKeyPair: AsymmetricCipherKeyPair = suite.getHPKE().generatePrivateKey()
    let leafKeyPair: AsymmetricCipherKeyPair = suite.getHPKE().generatePrivateKey()
    let sigKeyPair: AsymmetricCipherKeyPair = suite.generateSignatureKeyPair()
    let identity: Array<Int8> = request.getIdentity().toByteArray()
    let cred: Credential = Credential.forBasic(identity)
    let leafNode: LeafNode = new LeafNode(            suite,            suite.getHPKE().serializePublicKey(leafKeyPair.getPublic()),            suite.serializeSignaturePublicKey(sigKeyPair.getPublic()),            cred,            new Capabilities(),            new LifeTime(),            ArrayList(),            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate())        )
    let kp: KeyPackage = new KeyPackage(            suite,            suite.getHPKE().serializePublicKey(initKeyPair.getPublic()),            leafNode,            ArrayList(),            suite.serializeSignaturePrivateKey(sigKeyPair.getPrivate())        )
    let ratchetTreeBytes: Array<Int8> = request.getRatchetTree().toByteArray()
    var ratchetTree: TreeKEMPublicKey? = null
    if (ratchetTreeBytes.size > 0)        {
            ratchetTree = (TreeKEMPublicKey)MLSInputStream.decode(ratchetTreeBytes, TreeKEMPublicKey.class);
            ratchetTree.setSuite(suite) {
    }
    var removeIndex: LeafIndex? = null
    let removePrior: Bool = request.getRemovePrior()
    if (removePrior)        {
            // same as importTree()
            TreeKEMPublicKey outTree = null;
            for (Extension ext : groupInfo.getExtensions())
            {
                outTree = ext.getRatchetTree();
                if (outTree != null)
                {
                    break;
                }
            }
            if (ratchetTree != null)
            {
                outTree = TreeKEMPublicKey.clone(ratchetTree);
            }
            else if (outTree == null)
            {
                throw new Exception("No tree available");
            }

            // Scan through to find a matching identity
            for (int i = 0; i < outTree.getSize().leafCount(); i++)
            {
                LeafIndex index = new LeafIndex(i);
                LeafNode leaf = outTree.getLeafNode(index);
                if (leaf == null)
                {
                    continue;
                }

                if (!Arrays == identity, leaf.getCredential(.getIdentity()))
                {
                    continue;
                }
                removeIndex = index;
            }
            if (removeIndex == null)
            {
                throw new Exception("Prior appearance not found") {
        ;
            }
    }
    // Install PSKs
    all PSKs        Map<Secret, byte[]> externalPSKs = HashMap()
    for (i in 0..request.getPsksCount()) {
        MlsClient.PreSharedKey psk = request.getPsks(i)
        let pskID: Secret = new Secret(psk.getPskId().toByteArray())
        let pskSecret: Array<Int8> = psk.getPskSecret().toByteArray()
        externalPSKs.put(pskID, pskSecret)
    }
    let leafSecret: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    random.nextBytes(leafSecret)
    Group.GroupWithMessage gwm = Group.externalJoin(            new Secret(leafSecret),            sigKeyPair,            kp,            groupInfo,            ratchetTree,            new Group.MessageOptions(false, new byte[0], 0),// encrypt should be false for external join!            removeIndex,            externalPSKs        )
    let stateID: Int64 = storeGroup(gwm.group, false)
    MlsClient.ExternalJoinResponse response = MlsClient.ExternalJoinResponse.newBuilder()            .setStateId(stateID)            .setCommit(ByteString.copyFrom(MLSOutputStream.encode(gwm.message)))            .setEpochAuthenticator(ByteString.copyFrom(gwm.group.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func externalJoin(request: MlsClient.ExternalJoinRequest, responseObserver: StreamObserver<MlsClient.ExternalJoinResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                externalJoinImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func groupInfoImpl(entry: CachedGroup, request: MlsClient.GroupInfoRequest, responseObserver: StreamObserver<MlsClient.GroupInfoResponse>) {
    let inlineTree: Bool = !request.getExternalTree()
    let groupInfo: MLSMessage = entry.group.getGroupInfo(inlineTree)
    MlsClient.GroupInfoResponse.Builder builder = MlsClient.GroupInfoResponse.newBuilder()            .setGroupInfo(ByteString.copyFrom(MLSOutputStream.encode(groupInfo)))
    if (!inlineTree)        {
            builder.setRatchetTree(ByteString.copyFrom(MLSOutputStream.encode(entry.group.getTree()))) {
    }
    MlsClient.GroupInfoResponse response = builder.build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func groupInfo(request: MlsClient.GroupInfoRequest, responseObserver: StreamObserver<MlsClient.GroupInfoResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                groupInfoImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func stateAuthImpl(entry: CachedGroup, request: MlsClient.StateAuthRequest, responseObserver: StreamObserver<MlsClient.StateAuthResponse>) {
    MlsClient.StateAuthResponse response = MlsClient.StateAuthResponse.newBuilder()            .setStateAuthSecret(ByteString.copyFrom(entry.group.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func stateAuth(request: MlsClient.StateAuthRequest, responseObserver: StreamObserver<MlsClient.StateAuthResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                stateAuthImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func exportImpl(entry: CachedGroup, request: MlsClient.ExportRequest, responseObserver: StreamObserver<MlsClient.ExportResponse>) {
    let label: String = request.getLabel()
    let context: Array<Int8> = request.getContext().toByteArray()
    let size: Int64 = request.getKeyLength()
    let secret: Array<Int8> = entry.group.getKeySchedule().MLSExporter(label, context, size)
    MlsClient.ExportResponse response = MlsClient.ExportResponse.newBuilder()            .setExportedSecret(ByteString.copyFrom(secret))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func export(request: MlsClient.ExportRequest, responseObserver: StreamObserver<MlsClient.ExportResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                exportImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func protectImpl(entry: CachedGroup, request: MlsClient.ProtectRequest, responseObserver: StreamObserver<MlsClient.ProtectResponse>) {
    let ct: MLSMessage = entry.group.protect(            request.getAuthenticatedData().toByteArray(),            request.getPlaintext().toByteArray(),            0        )
    MlsClient.ProtectResponse response = MlsClient.ProtectResponse.newBuilder()            .setCiphertext(ByteString.copyFrom(MLSOutputStream.encode(ct)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func protect(request: MlsClient.ProtectRequest, responseObserver: StreamObserver<MlsClient.ProtectResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                protectImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func unprotectImpl(entry: CachedGroup, request: MlsClient.UnprotectRequest, responseObserver: StreamObserver<MlsClient.UnprotectResponse>) {
    let ct: MLSMessage = (MLSInputStream.decode(request.getCiphertext().toByteArray(), MLSMessage.class) as MLSMessage)
    // Locate the right epoch to decrypt with
    rypt with        byte[] groupID = entry.group.getGroupID()
    let epoch: Int64 = ct.getEpoch()
    let group: Group = entry.group
    if (entry.group.getEpoch() != epoch)        {
            CachedGroup cached = findState(groupID, epoch);
            if (cached == null)
            {
                throw new Exception("Unknown state for unprotect") {
        ;
            }
            group = cached.group
    }
    // Decrypt the message
    e message        byte[][] authAndPt = group.unprotect(ct)
    let aad: Array<Int8> = authAndPt[0]
    let pt: Array<Int8> = authAndPt[1]
    MlsClient.UnprotectResponse response = MlsClient.UnprotectResponse.newBuilder()            .setAuthenticatedData(ByteString.copyFrom(aad))            .setPlaintext(ByteString.copyFrom(pt))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func unprotect(request: MlsClient.UnprotectRequest, responseObserver: StreamObserver<MlsClient.UnprotectResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                unprotectImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func storePSKImpl(request: MlsClient.StorePSKRequest, responseObserver: StreamObserver<MlsClient.StorePSKResponse>) {
    MlsClient.StorePSKResponse response = MlsClient.StorePSKResponse.newBuilder().build()
    let id: Int64 = request.getStateOrTransactionId()
    let pskId: Secret = new Secret(request.getPskId().toByteArray())
    let pskSecret: Array<Int8> = request.getPskSecret().toByteArray()
    let join: CachedJoin = loadJoin(id)
    if (join != null)        {
            join.externalPsks.put(pskId, pskSecret);
            responseObserver.onNext(response);
            responseObserver.onCompleted() {
        ;
            return
    }
    let cached: CachedGroup = loadGroup(id)
    if (cached == null)        {
            throw Status.NOT_FOUND.withDescription("Unknown state").asException() {
    }
    cached.group.insertExternalPsk(pskId, pskSecret)
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func storePSK(request: MlsClient.StorePSKRequest, responseObserver: StreamObserver<MlsClient.StorePSKResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                storePSKImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func addProposalImpl(entry: CachedGroup, request: MlsClient.AddProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let keyPackage: MLSMessage = (MLSInputStream.decode(request.getKeyPackage().toByteArray(), MLSMessage.class) as MLSMessage)
    let message: MLSMessage = entry.group.append(keyPackage.keyPackage, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func addProposal(request: MlsClient.AddProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                addProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func updateProposalImpl(entry: CachedGroup, request: MlsClient.UpdateProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let leafSk: AsymmetricCipherKeyPair = entry.group.getSuite().getHPKE().generatePrivateKey()
    let update: Proposal = entry.group.updateProposal(leafSk, new Group.LeafNodeOptions())
    let message: MLSMessage = entry.group.update(update, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func updateProposal(request: MlsClient.UpdateProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                updateProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func removeProposalImpl(entry: CachedGroup, request: MlsClient.RemoveProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let removedIndex: LeafIndex = findMember(entry.group.getTree(), request.getRemovedId().toByteArray())
    let message: MLSMessage = entry.group.remove(removedIndex, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func removeProposal(request: MlsClient.RemoveProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                removeProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func externalPSKProposalImpl(entry: CachedGroup, request: MlsClient.ExternalPSKProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let pskID: Array<Int8> = request.getPskId().toByteArray()
    let message: MLSMessage = entry.group.preSharedKey(pskID, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func externalPSKProposal(request: MlsClient.ExternalPSKProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                externalPSKProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func resumptionPSKProposalImpl(entry: CachedGroup, request: MlsClient.ResumptionPSKProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let message: MLSMessage = entry.group.preSharedKey(entry.group.getGroupID(), request.getEpochId(), entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func resumptionPSKProposal(request: MlsClient.ResumptionPSKProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                resumptionPSKProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func groupContextExtensionsProposalImpl(entry: CachedGroup, request: MlsClient.GroupContextExtensionsProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let extList: Extension = ArrayList()
    for (i in 0..request.getExtensionsCount()) {
        let ext: Extension = new Extension(request.getExtensions(i).getExtensionType(), request.getExtensions(i).getExtensionData().toByteArray())
        extList.append(ext)
    }
    let message: MLSMessage = entry.group.groupContextExtensions(extList, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func groupContextExtensionsProposal(request: MlsClient.GroupContextExtensionsProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                groupContextExtensionsProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func commitImpl(entry: CachedGroup, request: MlsClient.CommitRequest, responseObserver: StreamObserver<MlsClient.CommitResponse>) {
    let byRefSize: Int64 = request.getByReferenceCount()
    for (i in 0..byRefSize) {
        let msg: Array<Int8> = request.getByReference(i).toByteArray()
        let shouldBeNull: Group = entry.group.handle(msg, null)
        if (shouldBeNull != null)            {
                throw new Exception("Commit included among proposals") {
        }
    }
    // create by value proposals
    proposals        List<Proposal> byValue = ArrayList()
    for (i in 0..request.getByValueCount()) {
        MlsClient.ProposalDescription desc = request.getByValue(i)
        let proposal: Proposal = proposalFromDescription(                entry.group.getSuite(),                entry.group.getGroupID(),                entry.group.getTree(),                desc            )
        byValue.append(proposal)
    }
    let forcePath: Bool = request.getForcePath()
    let inlineTree: Bool = !request.getExternalTree()
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    let leafSecret: Array<Int8> = Array<Int8>(entry.group.getSuite().getKDF().getHashLength())
    random.nextBytes(leafSecret)
    Group.GroupWithMessage gwm = entry.group.commit(            new Secret(leafSecret),            new Group.CommitOptions(byValue, inlineTree, forcePath, null),            entry.messageOptions,            new Group.CommitParameters(NORMAL_COMMIT_PARAMS)        )
    let commitBytes: Array<Int8> = MLSOutputStream.encode(gwm.message)
    gwm.message.wireFormat = WireFormat.mls_welcome
    let welcomeBytes: Array<Int8> = MLSOutputStream.encode(gwm.message)
    let nextID: Int64 = storeGroup(gwm.group, entry.encryptHandshake)
    entry.pendingCommit = commitBytes
    entry.pendingGroupID = nextID
    MlsClient.CommitResponse.Builder builder = MlsClient.CommitResponse.newBuilder()            .setCommit(ByteString.copyFrom(commitBytes))            .setWelcome(ByteString.copyFrom(welcomeBytes))
    if (!inlineTree)        {
            builder.setRatchetTree(ByteString.copyFrom(MLSOutputStream.encode(gwm.group.getTree()))) {
    }
    responseObserver.onNext(builder.build())
    responseObserver.onCompleted()
    }

    public func commit(request: MlsClient.CommitRequest, responseObserver: StreamObserver<MlsClient.CommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                commitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func handleCommitImpl(entry: CachedGroup, request: MlsClient.HandleCommitRequest, responseObserver: StreamObserver<MlsClient.HandleCommitResponse>) {
    // Handle our own commits with caching
    caching        byte[] commitBytes = request.getCommit().toByteArray()
    if (entry.pendingCommit != null && Arrays == commitBytes, entry.pendingCommit)        {
            MlsClient.HandleCommitResponse response = MlsClient.HandleCommitResponse.newBuilder()
                .setStateId(entry.pendingGroupID)
                .build();
            entry.resetPending();

            responseObserver.onNext(response);
            responseObserver.onCompleted() {
        ;
            return
    }
    else if (entry.pendingGroupID != -1)        {
            removeGroup(entry.pendingGroupID);
            entry.resetPending();
        }
    let proposalSize: Int64 = request.getProposalCount()
    for (i in 0..proposalSize) {
        let messageBytes: Array<Int8> = request.getProposal(i).toByteArray()
        let shouldBeNull: Group = entry.group.handle(messageBytes, null)
        if (shouldBeNull != null)            {
                throw new Exception("Commit included among proposals") {
        }
    }
    let next: Group = entry.group.handle(commitBytes, null)
    if (next == null)        {
            throw new Exception("Commit failed to produce a new state") {
    }
    let epochAuthenticator: Array<Int8> = next.getEpochAuthenticator()
    let nextID: Int64 = storeGroup(next, entry.encryptHandshake)
    MlsClient.HandleCommitResponse response = MlsClient.HandleCommitResponse.newBuilder()            .setStateId(nextID)            .setEpochAuthenticator(ByteString.copyFrom(epochAuthenticator))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handleCommit(request: MlsClient.HandleCommitRequest, responseObserver: StreamObserver<MlsClient.HandleCommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                handleCommitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func handlePendingCommitImpl(entry: CachedGroup, request: MlsClient.HandlePendingCommitRequest, responseObserver: StreamObserver<MlsClient.HandleCommitResponse>) {
    if (entry.pendingCommit == null || entry.pendingGroupID == -1)        {
            throw new Exception("No pending commit to handle") {
    }
    let nextID: Int64 = entry.pendingGroupID
    let next: CachedGroup = loadGroup(nextID)
    if (next == null)        {
            throw new Exception("No Internal error: No state for next ID") {
    }
    let epochAuthenticator: Array<Int8> = next.group.getEpochAuthenticator()
    MlsClient.HandleCommitResponse response = MlsClient.HandleCommitResponse.newBuilder()            .setStateId(nextID)            .setEpochAuthenticator(ByteString.copyFrom(epochAuthenticator))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handlePendingCommit(request: MlsClient.HandlePendingCommitRequest, responseObserver: StreamObserver<MlsClient.HandleCommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                handlePendingCommitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func reInitProposalImpl(entry: CachedGroup, request: MlsClient.ReInitProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let groupID: Array<Int8> = request.getGroupId().toByteArray()
    let version: ProtocolVersion = ProtocolVersion.mls10
    let suite: MlsCipherSuite = MlsCipherSuite.getSuite((short)request.getCipherSuite())
    let extList: Extension = ArrayList()
    for (i in 0..request.getExtensionsCount()) {
        let ext: Extension = new Extension(request.getExtensions(i).getExtensionType(), request.getExtensions(i).getExtensionData().toByteArray())
        extList.append(ext)
    }
    let message: MLSMessage = entry.group.reinit(groupID, version, suite, extList, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(message)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func reInitProposal(request: MlsClient.ReInitProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                reInitProposalImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func reInitCommitImpl(entry: CachedGroup, request: MlsClient.CommitRequest, responseObserver: StreamObserver<MlsClient.CommitResponse>) {
    let inlineTree: Bool = !request.getExternalTree()
    let forcePath: Bool = request.getForcePath()
    // For now ReInit proposal must be provided by reference
    reference        if (request.getByReferenceCount() != 1)        {
            throw new Exception("Malformed ReInit CommitRequest");
        }
    let reinitProposal: Array<Int8> = request.getByReference(0).toByteArray()
    let shouldBeNull: Group = entry.group.handle(reinitProposal, null)
    if (shouldBeNull != null)        {
            throw new Exception("Commit included among proposals") {
    }
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    let leafSecret: Array<Int8> = Array<Int8>(entry.group.getSuite().getKDF().getHashLength())
    random.nextBytes(leafSecret)
    Group.CommitOptions commitOptions = new Group.CommitOptions(ArrayList(), inlineTree, forcePath, null)
    Group.TombstoneWithMessage twm = entry.group.reinitCommit(leafSecret, commitOptions, entry.messageOptions)
    // cache the reinit
    he reinit        LeafNode leaf = entry.group.getTree().getLeafNode(entry.group.getIndex())
    let identity: Array<Int8> = leaf.getCredential().getIdentity()
    let kpSk: KeyPackageWithSecrets = newKeyPackage(twm.getSuite(), identity)
    let reinitID: Int64 = storeReinit(kpSk, twm, entry.encryptHandshake)
    let commitBytes: Array<Int8> = MLSOutputStream.encode(twm.getMessage())
    MlsClient.CommitResponse response = MlsClient.CommitResponse.newBuilder()            .setCommit(ByteString.copyFrom(commitBytes))            .build()
    entry.pendingCommit = commitBytes
    entry.pendingGroupID = reinitID
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func reInitCommit(request: MlsClient.CommitRequest, responseObserver: StreamObserver<MlsClient.CommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                reInitCommitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func handlePendingReInitCommitImpl(entry: CachedGroup, request: MlsClient.HandlePendingCommitRequest, responseObserver: StreamObserver<MlsClient.HandleReInitCommitResponse>) {
    if (entry.pendingCommit == null || entry.pendingGroupID == -1)        {
            throw new Exception("No pending commit to handle") {
    }
    let reinitID: Int64 = entry.pendingGroupID
    let reinit: CachedReinit = loadReinit(reinitID)
    if (reinit == null)        {
            throw new Exception("Internal error: No state for next ID") {
    }
    MlsClient.HandleReInitCommitResponse response = MlsClient.HandleReInitCommitResponse.newBuilder()            .setReinitId(reinitID)            .setKeyPackage(ByteString.copyFrom(MLSOutputStream.encode(MLSMessage.keyPackage(reinit.kpSk.keyPackage))))            .setEpochAuthenticator(ByteString.copyFrom(reinit.tombstone.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handlePendingReInitCommit(request: MlsClient.HandlePendingCommitRequest, responseObserver: StreamObserver<MlsClient.HandleReInitCommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                handlePendingReInitCommitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func handleReInitCommitImpl(entry: CachedGroup, request: MlsClient.HandleCommitRequest, responseObserver: StreamObserver<MlsClient.HandleReInitCommitResponse>) {
    //TODO: Reinit proposal must be provided by reference for now
    for now        if (request.getProposalCount() != 1)        {
            throw new Exception("Malformed ReInit CommitRequest");
        }
    let reinitMessage: Array<Int8> = request.getProposal(0).toByteArray()
    let shouldBeNull: Group = entry.group.handle(reinitMessage, null)
    if (shouldBeNull != null)        {
            throw new Exception("Commit included among proposals") {
    }
    let commit: MLSMessage = (MLSInputStream.decode(request.getCommit().toByteArray(), MLSMessage.class) as MLSMessage)
    Group.Tombstone tombstone = entry.group.handleReinitCommit(commit)
    // Cache the reinit
    he reinit        LeafNode leafNode = entry.group.getTree().getLeafNode(entry.group.getIndex())
    let identity: Array<Int8> = leafNode.getCredential().getIdentity()
    let kpSk: KeyPackageWithSecrets = newKeyPackage(tombstone.getSuite(), identity)
    let reinitID: Int64 = storeReinit(kpSk, tombstone, entry.encryptHandshake)
    MlsClient.HandleReInitCommitResponse response = MlsClient.HandleReInitCommitResponse.newBuilder()            .setReinitId(reinitID)            .setKeyPackage(ByteString.copyFrom(MLSOutputStream.encode(MLSMessage.keyPackage(kpSk.keyPackage))))            .setEpochAuthenticator(ByteString.copyFrom(tombstone.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handleReInitCommit(request: MlsClient.HandleCommitRequest, responseObserver: StreamObserver<MlsClient.HandleReInitCommitResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                handleReInitCommitImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func reInitWelcomeImpl(request: MlsClient.ReInitWelcomeRequest, responseObserver: StreamObserver<MlsClient.CreateSubgroupResponse>) {
    // Load the reinit
    e reinit        CachedReinit reinit = loadReinit(request.getReinitId())
    if (reinit == null)        {
            throw Status.INVALID_ARGUMENT.withDescription("Unknown reinit ID").asException() {
    }
    // Import the KeyPackages
    yPackages        List<KeyPackage> keyPackages = ArrayList()
    for (i in 0..request.getKeyPackageCount()) {
        let message: MLSMessage = (MLSInputStream.decode(request.getKeyPackage(i).toByteArray(), MLSMessage.class) as MLSMessage)
        keyPackages.append(message.keyPackage)
    }
    // Create the Welcome
    e Welcome        boolean inlineTree = !request.getExternalTree()
    let forcePath: Bool = request.getForcePath()
    let suite: MlsCipherSuite = reinit.tombstone.getSuite()
    let leafSecret: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    Group.GroupWithMessage gwm = reinit.tombstone.createWelcome(            reinit.kpSk.encryptionKeyPair,            suite.serializeSignaturePrivateKey(reinit.kpSk.signatureKeyPair.getPrivate()),            reinit.kpSk.keyPackage.getLeafNode(),            keyPackages,            leafSecret,            new Group.CommitOptions(null, inlineTree, forcePath, null)        )
    let welcomeData: Array<Int8> = MLSOutputStream.encode(gwm.message)
    // Store the resulting state
    ing state        int stateID = storeGroup(gwm.group, reinit.encryptHandshake)
    MlsClient.CreateSubgroupResponse.Builder builder = MlsClient.CreateSubgroupResponse.newBuilder()            .setStateId(stateID)            .setWelcome(ByteString.copyFrom(welcomeData))            .setEpochAuthenticator(ByteString.copyFrom(gwm.group.getEpochAuthenticator()))
    if (!inlineTree)        {
            builder.setRatchetTree(ByteString.copyFrom(MLSOutputStream.encode(gwm.group.getTree()))) {
    }
    responseObserver.onNext(builder.build())
    responseObserver.onCompleted()
    }

    public func reInitWelcome(request: MlsClient.ReInitWelcomeRequest, responseObserver: StreamObserver<MlsClient.CreateSubgroupResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                reInitWelcomeImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func handleReInitWelcomeImpl(request: MlsClient.HandleReInitWelcomeRequest, responseObserver: StreamObserver<MlsClient.JoinGroupResponse>) {
    // Load the reinit
    e reinit        CachedReinit reinit = loadReinit(request.getReinitId())
    if (reinit == null)        {
            throw Status.INVALID_ARGUMENT.withDescription("Unknown reinit ID").asException() {
    }
    // Process the welcome
    e welcome        MLSMessage welcome = (MLSMessage)MLSInputStream.decode(request.getWelcome().toByteArray(), MLSMessage.class)
    let ratchetTreeBytes: Array<Int8> = request.getRatchetTree().toByteArray()
    var ratchetTree: TreeKEMPublicKey? = null
    if (ratchetTreeBytes.size > 0)        {
            ratchetTree = (TreeKEMPublicKey)MLSInputStream.decode(ratchetTreeBytes, TreeKEMPublicKey.class);
            ratchetTree.setSuite(welcome.getCipherSuite()) {
    }
    let group: Group = reinit.tombstone.handleWelcome(            reinit.kpSk.initKeyPair,            reinit.kpSk.encryptionKeyPair,            reinit.kpSk.signatureKeyPair,            reinit.kpSk.keyPackage,            welcome,            ratchetTree        )
    // Store the resulting group
    ing group        int stateID = storeGroup(group, reinit.encryptHandshake)
    MlsClient.JoinGroupResponse response = MlsClient.JoinGroupResponse.newBuilder()            .setStateId(stateID)            .setEpochAuthenticator(ByteString.copyFrom(group.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handleReInitWelcome(request: MlsClient.HandleReInitWelcomeRequest, responseObserver: StreamObserver<MlsClient.JoinGroupResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                handleReInitWelcomeImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func createBranchImpl(entry: CachedGroup, request: MlsClient.CreateBranchRequest, responseObserver: StreamObserver<MlsClient.CreateSubgroupResponse>) {
    // Import KeyPackages
    Packages        List<KeyPackage> keyPackages = ArrayList()
    for (i in 0..request.getKeyPackagesCount()) {
        let message: MLSMessage = (MLSInputStream.decode(request.getKeyPackages(i).toByteArray(), MLSMessage.class) as MLSMessage)
        keyPackages.append(message.keyPackage)
    }
    // Import extensions
    xtensions        List<Extension> extList = ArrayList()
    for (i in 0..request.getExtensionsCount()) {
        let ext: Extension = new Extension(request.getExtensions(i).getExtensionType(), request.getExtensions(i).getExtensionData().toByteArray())
        extList.append(ext)
    }
    // Create the branch
    he branch        LeafNode leaf = entry.group.getTree().getLeafNode(entry.group.getIndex())
    let identity: Array<Int8> = leaf.getCredential().getIdentity()
    let inlineTree: Bool = !request.getExternalTree()
    let forcePath: Bool = request.getForcePath()
    let groupID: Array<Int8> = request.getGroupId().toByteArray()
    let suite: MlsCipherSuite = entry.group.getSuite()
    let kpSK: KeyPackageWithSecrets = newKeyPackage(suite, identity)
    let leafSecret: Array<Int8> = Array<Int8>(suite.getKDF().getHashLength())
    let random: SecureRandom = CryptoServicesRegistrar.getSecureRandom()
    random.nextBytes(leafSecret)
    Group.GroupWithMessage gwm = entry.group.createBranch(            groupID,            kpSK.encryptionKeyPair,            kpSK.signatureKeyPair,            kpSK.keyPackage.getLeafNode(),            extList,            keyPackages,            leafSecret,            new Group.CommitOptions(null, inlineTree, forcePath, null)        )
    let nextID: Int64 = storeGroup(gwm.group, entry.encryptHandshake)
    MlsClient.CreateSubgroupResponse.Builder builder = MlsClient.CreateSubgroupResponse.newBuilder()            .setStateId(nextID)            .setWelcome(ByteString.copyFrom(MLSOutputStream.encode(gwm.message)))            .setEpochAuthenticator(ByteString.copyFrom(gwm.group.getEpochAuthenticator()))
    if (!inlineTree)        {
            builder.setRatchetTree(ByteString.copyFrom(MLSOutputStream.encode(gwm.group.getTree()))) {
    }
    responseObserver.onNext(builder.build())
    responseObserver.onCompleted()
    }

    public func createBranch(request: MlsClient.CreateBranchRequest, responseObserver: StreamObserver<MlsClient.CreateSubgroupResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                createBranchImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func handleBranchImpl(entry: CachedGroup, request: MlsClient.HandleBranchRequest, responseObserver: StreamObserver<MlsClient.HandleBranchResponse>) {
    let join: CachedJoin = loadJoin(request.getTransactionId())
    if (join == null)        {
            throw Status.INVALID_ARGUMENT.withDescription("Unknown transaction ID").asException() {
    }
    let welcome: MLSMessage = (MLSInputStream.decode(request.getWelcome().toByteArray(), MLSMessage.class) as MLSMessage)
    let ratchetTreeBytes: Array<Int8> = request.getRatchetTree().toByteArray()
    var ratchetTree: TreeKEMPublicKey? = null
    if (ratchetTreeBytes.size > 0)        {
            ratchetTree = (TreeKEMPublicKey)MLSInputStream.decode(ratchetTreeBytes, TreeKEMPublicKey.class);
            ratchetTree.setSuite(welcome.getCipherSuite()) {
    }
    let group: Group = entry.group.handleBranch(            join.kpSecrets.initKeyPair,            join.kpSecrets.encryptionKeyPair,            join.kpSecrets.signatureKeyPair,            join.kpSecrets.keyPackage,            welcome,            ratchetTree        )
    let stateID: Int64 = storeGroup(group, entry.encryptHandshake)
    MlsClient.HandleBranchResponse response = MlsClient.HandleBranchResponse.newBuilder()            .setStateId(stateID)            .setEpochAuthenticator(ByteString.copyFrom(group.getEpochAuthenticator()))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func handleBranch(request: MlsClient.HandleBranchRequest, responseObserver: StreamObserver<MlsClient.HandleBranchResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                handleBranchImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func newMemberAddProposalImpl(request: MlsClient.NewMemberAddProposalRequest, responseObserver: StreamObserver<MlsClient.NewMemberAddProposalResponse>) {
    let groupInfoMsg: MLSMessage = (MLSInputStream.decode(request.getGroupInfo().toByteArray(), MLSMessage.class) as MLSMessage)
    let groupInfo: GroupInfo = groupInfoMsg.groupInfo
    let suite: MlsCipherSuite = groupInfo.getSuite()
    let kpSk: KeyPackageWithSecrets = newKeyPackage(suite, request.getIdentity().toByteArray())
    let initSk: Array<Int8> = suite.getHPKE().serializePrivateKey(kpSk.initKeyPair.getPrivate())
    let encryptionSk: Array<Int8> = suite.getHPKE().serializePrivateKey(kpSk.encryptionKeyPair.getPrivate())
    let signatureSk: Array<Int8> = suite.serializeSignaturePrivateKey(kpSk.signatureKeyPair.getPrivate())
    let proposal: MLSMessage = Group.newMemberAdd(            groupInfo.getGroupID(),            groupInfo.getEpoch(),            kpSk.keyPackage,            kpSk.signatureKeyPair        )
    let joinID: Int64 = storeJoin(kpSk)
    MlsClient.NewMemberAddProposalResponse response = MlsClient.NewMemberAddProposalResponse.newBuilder()            .setInitPriv(ByteString.copyFrom(initSk))            .setEncryptionPriv(ByteString.copyFrom(encryptionSk))            .setSignaturePriv(ByteString.copyFrom(signatureSk))            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(proposal)))            .setTransactionId(joinID)            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func newMemberAddProposal(request: MlsClient.NewMemberAddProposalRequest, responseObserver: StreamObserver<MlsClient.NewMemberAddProposalResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                newMemberAddProposalImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func createExternalSignerImpl(request: MlsClient.CreateExternalSignerRequest, responseObserver: StreamObserver<MlsClient.CreateExternalSignerResponse>) {
    let suite: MlsCipherSuite = MlsCipherSuite.getSuite((short)request.getCipherSuite())
    let sigSk: AsymmetricCipherKeyPair = suite.generateSignatureKeyPair()
    let cred: Credential = Credential.forBasic(request.getIdentity().toByteArray())
    let extSender: ExternalSender = new ExternalSender(suite.serializeSignaturePublicKey(sigSk.getPublic()), cred)
    let signerID: Int64 = storeSigner(suite.serializeSignaturePrivateKey(sigSk.getPrivate()))
    MlsClient.CreateExternalSignerResponse response = MlsClient.CreateExternalSignerResponse.newBuilder()            .setExternalSender(ByteString.copyFrom(MLSOutputStream.encode(extSender)))            .setSignerId(signerID)            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func createExternalSigner(request: MlsClient.CreateExternalSignerRequest, responseObserver: StreamObserver<MlsClient.CreateExternalSignerResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                createExternalSignerImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func addExternalSignerImpl(entry: CachedGroup, request: MlsClient.AddExternalSignerRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let extSender: Array<Int8> = request.getExternalSender().toByteArray()
    let extList: Extension = ArrayList(entry.group.getExtensions())
    let extSenders: ExternalSender = ArrayList()
    for (ext in extList) {
        if (ext.extensionType == ExtensionType.EXTERNAL_SENDERS)            {
                extSenders = ext.getSenders() {
        }
    }
    extList = ArrayList()
    extSenders.append((ExternalSender)MLSInputStream.decode(extSender, ExternalSender.class))
    extList.append(Extension.externalSender(extSenders))
    let proposal: MLSMessage = entry.group.groupContextExtensions(extList, entry.messageOptions)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(proposal)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func addExternalSigner(request: MlsClient.AddExternalSignerRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    stateWrap(new FunctionWithState()        {
            @Override
            public void run(CachedGroup group)
                throws Exception
            {
                addExternalSignerImpl(group, request, responseObserver);
            }
        }
    , request, responseObserver)
    }

    public func externalSignerProposalImpl(request: MlsClient.ExternalSignerProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    let groupMsgData: Array<Int8> = request.getGroupInfo().toByteArray()
    let groupMsg: MLSMessage = (MLSInputStream.decode(groupMsgData, MLSMessage.class) as MLSMessage)
    let groupInfo: GroupInfo = groupMsg.groupInfo
    let suite: MlsCipherSuite = groupInfo.getSuite()
    let groupID: Array<Int8> = groupInfo.getGroupID()
    let epoch: Int64 = groupInfo.getEpoch()
    let treeData: Array<Int8> = request.getRatchetTree().toByteArray()
    let tree: TreeKEMPublicKey = (MLSInputStream.decode(treeData, TreeKEMPublicKey.class) as TreeKEMPublicKey)
    // Look up the signer
    he signer        byte[] sigPriv = loadSigner(request.getSignerId())
    if (sigPriv == null)        {
            throw new Exception("Unknown signer ID") {
    }
    let sigPub: Array<Int8> = suite.serializeSignaturePublicKey(suite.deserializeSignaturePrivateKey(sigPriv).getPublic())
    // Look up the signer index of this signer
    is signer        List<ExternalSender> extSenders = ArrayList()
    for (ext in groupInfo.getGroupContext() {
        .getExtensions())        {
            if (ext.extensionType == ExtensionType.EXTERNAL_SENDERS)
            {
                extSenders = ext.getSenders();
            }
    }
    let sigIndex: Int64 = -1
    for (i in 0..extSenders.size) {
        if (Arrays == extSenders[i.getSignatureKey(], sigPub)) {
            sigIndex = i
        }
    }
    if (sigIndex == -1)        {
            throw new Exception("Requested signer not allowed for this group") {
    }
    // Sign the proposal
    proposal        Proposal proposal = proposalFromDescription(suite, groupID, tree, request.getDescription())
    let signedProposal: MLSMessage = MLSMessage.externalProposal(suite, groupID, epoch, proposal, sigIndex, sigPriv)
    MlsClient.ProposalResponse response = MlsClient.ProposalResponse.newBuilder()            .setProposal(ByteString.copyFrom(MLSOutputStream.encode(signedProposal)))            .build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func externalSignerProposal(request: MlsClient.ExternalSignerProposalRequest, responseObserver: StreamObserver<MlsClient.ProposalResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                externalSignerProposalImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

    public func freeImpl(request: MlsClient.FreeRequest, responseObserver: StreamObserver<MlsClient.FreeResponse>) {
    let stateID: Int64 = request.getStateId()
    if (!groupCache.containsKey(stateID))        {
            throw Status.NOT_FOUND.withDescription("Unknown state").asException() {
    }
    removeGroup(stateID)
    MlsClient.FreeResponse response = MlsClient.FreeResponse.newBuilder().build()
    responseObserver.onNext(response)
    responseObserver.onCompleted()
    }

    public func free(request: MlsClient.FreeRequest, responseObserver: StreamObserver<MlsClient.FreeResponse>) {
    catchWrap(new Function()        {
            @Override
            public void run()
                throws Exception
            {
                freeImpl(request, responseObserver);
            }
        }
    , responseObserver)
    }

}