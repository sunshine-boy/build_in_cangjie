// Proposal.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Proposal
// 模块: bouncycastle::mls::codec

use bouncycastle::mls::TreeKEM::LeafIndex
use bouncycastle::mls::TreeKEM::LeafNode
use bouncycastle::mls::crypto::MlsCipherSuite
use std::collection
use std::io

class Proposal {

    public func getAdd(): Add {
    return add
    }

    public func getUpdate(): Update {
    return update
    }

    public func getRemove(): Remove {
    return remove
    }

    public func getPreSharedKey(): PreSharedKey {
    return preSharedKey
    }

    public func getReInit(): ReInit {
    return reInit
    }

    public func getExternalInit(): ExternalInit {
    return externalInit
    }

    public func getGroupContextExtensions(): GroupContextExtensions {
    return groupContextExtensions
    }

    public func getLeafNode(): LeafNode {
    match (proposalType) {
        case ADD =>
        return add.keyPackage.leaf_node
        case UPDATE =>
        return update.leafNode
    }
    return null
    }

    public func getProposalType(): ProposalType {
    return proposalType
    }

    static public func add(newMember: KeyPackage): Proposal {
    return new Proposal(ProposalType.ADD,            new Add(newMember), null, null, null, null, null, null)
    }

    static public func update(leafNode: LeafNode): Proposal {
    return new Proposal(ProposalType.UPDATE, null,            new Update(leafNode), null, null, null, null, null)
    }

    static public func remove(removed: LeafIndex): Proposal {
    return new Proposal(ProposalType.REMOVE, null, null,            new Remove(removed), null, null, null, null)
    }

    static public func preSharedKey(pskID: PreSharedKeyID): Proposal {
    return new Proposal(ProposalType.PSK, null, null, null,            new PreSharedKey(pskID), null, null, null)
    }

    static public func reInit(group_id: Array<Int8>, version: ProtocolVersion, cipherSuite: MlsCipherSuite, extensions: Extension): Proposal {
    return new Proposal(ProposalType.REINIT, null, null, null, null,            new ReInit(group_id, version, cipherSuite, extensions), null, null)
    }

    static public func externalInit(kemOutput: Array<Int8>): Proposal {
    return new Proposal(ProposalType.EXTERNAL_INIT, null, null, null, null, null,            new ExternalInit(kemOutput), null)
    }

    static public func groupContextExtensions(extensions: Extension): Proposal {
    return new Proposal(ProposalType.GROUP_CONTEXT_EXTENSIONS, null, null, null, null, null, null,            new GroupContextExtensions(extensions))
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(proposalType)
    match (proposalType)        {
        case ADD:
            stream.write(add);
            break;
        case UPDATE:
            stream.write(update);
            break;
        case REMOVE:
            stream.write(remove);
            break;
        case PSK:
            stream.write(preSharedKey);
            break;
        case REINIT:
            stream.write(reInit);
            break;
        case EXTERNAL_INIT:
            stream.write(externalInit);
            break;
        case GROUP_CONTEXT_EXTENSIONS:
            stream.write(groupContextExtensions) {
    }
    }

    public func getVersion(): ProtocolVersion {
    return version
    }

    public func getGroupID(): Array<Int8> {
    return group_id
    }

    public func getSuite(): MlsCipherSuite {
    return suite
    }

    public func getExtensions(): Extension {
    return extensions
    }

}