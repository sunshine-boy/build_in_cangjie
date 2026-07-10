// PKIXPolicyNode.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PKIXPolicyNode
// 模块: bouncycastle::jce::provider

use bouncycastle::jce::cert::PolicyNode
use std::collection

class PKIXPolicyNode {

    public func addChild(_child: PKIXPolicyNode) {
    children.append(_child)
    _child.setParent(this)
    }

    public func getChildren(): Iterator {
    return children.iterator()
    }

    public func getDepth(): Int64 {
    return depth
    }

    public func getExpectedPolicies(): HashSet {
    return expectedPolicies
    }

    public func getParent(): PolicyNode {
    return parent
    }

    public func getPolicyQualifiers(): HashSet {
    return policyQualifiers
    }

    public func getValidPolicy(): String {
    return validPolicy
    }

    public func hasChildren(): Bool {
    return !children.size == 0
    }

    public func isCritical(): Bool {
    return critical
    }

    public func removeChild(_child: PKIXPolicyNode) {
    children.remove(_child)
    }

    public func setCritical(_critical: Bool) {
    critical = _critical
    }

    public func setParent(_parent: PKIXPolicyNode) {
    parent = _parent
    }

    public func toString(): String {
    return toString("")
    }

    public func clone(): Any {
    return copy()
    }

    public func copy(): PKIXPolicyNode {
    let _expectedPolicies: HashSet = HashSet()
    let _iter: Iterator = expectedPolicies.iterator()
    while (_iter.hasNext())        {
            _expectedPolicies.append(String((String)_iter.next())) {
    }
    let _policyQualifiers: HashSet = HashSet()
    _iter = policyQualifiers.iterator()
    while (_iter.hasNext())        {
            _policyQualifiers.append(String((String)_iter.next())) {
    }
    let _node: PKIXPolicyNode = new PKIXPolicyNode(new ArrayList(),                                                  depth,                                                  _expectedPolicies,                                                  null,                                                  _policyQualifiers,                                                  String(validPolicy),                                                  critical)
    _iter = children.iterator()
    while (_iter.hasNext())        {
            PKIXPolicyNode _child = ((PKIXPolicyNode)_iter.next()).copy();
            _child.setParent(_node);
            _node.addChild(_child) {
    }
    return _node
    }

    public func setExpectedPolicies(expectedPolicies: HashSet) {
    this.expectedPolicies = expectedPolicies
    }

}