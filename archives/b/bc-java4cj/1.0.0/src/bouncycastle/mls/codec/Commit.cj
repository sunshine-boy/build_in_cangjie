// Commit.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Commit
// 模块: bouncycastle::mls::codec

use std::collection
use std::io

class Commit {

    public func getProposals(): ProposalOrRef {
    return proposals
    }

    public func setUpdatePath(updatePath: UpdatePath) {
    this.updatePath = updatePath
    }

    public func getUpdatePath(): UpdatePath {
    return updatePath
    }

    public func validityExternal(): Array<Int8> {
    // External Commits MUST contain a path field (and is therefore a "full"
    // Commit). The joiner is added at the leftmost free leaf node (just as if
    // they were added with an Add proposal), and the path is calculated relative
    // to that leaf node.
    // The Commit MUST NOT include any proposals by reference, since an external
    // joiner cannot determine the validity of proposals sent within the group
    a "full"st as ifrelativeaf node. externalhe group        for (ProposalOrRef p : proposals)        {
            if (p.type == ProposalOrRefType.REFERENCE)
            {
                return null;
            }
        }
    if (updatePath == null) {
        return null
    }
    var extIndex: Int64
    while (extIndex < proposals.size) {
        if (proposals[extIndex].proposal.getProposalType() == ProposalType.EXTERNAL_INIT) {
            break
        }
        extIndex++
    }
    if (extIndex == proposals.size) {
        return null
    }
    return proposals[extIndex].proposal.externalInit.kemOutput
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.writeList(proposals)
    stream.writeOptional(updatePath)
    }

}