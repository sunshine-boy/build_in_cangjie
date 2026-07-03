/**
 * Cangjie Build Helper — VS Code 扩展主入口
 * 
 * 功能:
 *   1. 选中错误文本 → 右键 "🔍 知识图谱诊断" → 调用 cjc-run.py engine
 *   2. 保存 .cj 文件 → 自动运行预扫描 (可配置)
 *   3. 状态栏显示构建状态
 *   4. 诊断结果以 VS Code Diagnostic 显示
 */

const vscode = require('vscode');
const { exec } = require('child_process');
const path = require('path');
const fs = require('fs');

/**
 * 激活扩展
 */
function activate(context) {
    console.log('Cangjie Build Helper 已激活');

    // 查找 cjc-run.py 路径
    const cjcPath = findCjcPath();

    // 注册命令
    const engineDiagnose = vscode.commands.registerCommand(
        'cangjie-builder.engineDiagnose',
        () => handleEngineDiagnose(cjcPath)
    );

    const preScan = vscode.commands.registerCommand(
        'cangjie-builder.preScan',
        () => handlePreScan(cjcPath)
    );

    const buildProject = vscode.commands.registerCommand(
        'cangjie-builder.buildProject',
        () => handleBuildProject(cjcPath)
    );

    const quickFix = vscode.commands.registerCommand(
        'cangjie-builder.quickFixFromKg',
        () => handleQuickFix(cjcPath)
    );

    // 保存时自动 pre-scan
    const onSave = vscode.workspace.onDidSaveTextDocument((doc) => {
        const config = vscode.workspace.getConfiguration('cangjie-builder');
        if (config.get('autoPreScanOnSave') !== false && doc.fileName.endsWith('.cj')) {
            runPreScan(cjcPath, doc);
        }
    });

    // 诊断集合
    const diagnosticCollection = vscode.languages.createDiagnosticCollection('cangjie');

    context.subscriptions.push(
        engineDiagnose, preScan, buildProject, quickFix,
        onSave, diagnosticCollection
    );
}

/**
 * 查找 cjc-run.py 路径
 */
function findCjcPath() {
    const config = vscode.workspace.getConfiguration('cangjie-builder');
    const configuredPath = config.get('cjcPath');
    if (configuredPath) return configuredPath;

    // 在项目根目录查找
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (workspaceFolders) {
        const root = workspaceFolders[0].uri.fsPath;
        const candidates = [
            path.join(root, 'cjc-run.py'),
            path.join(root, 'scripts', 'cjc-run.py'),
        ];
        for (const cp of candidates) {
            if (fs.existsSync(cp)) return cp;
        }
    }
    return 'cjc-run.py'; // 回退到 PATH
}

/**
 * 获取项目 ID (从工作区路径推断)
 */
function getProjectId() {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders) return '';
    const root = workspaceFolders[0].uri.fsPath;
    // archives/{ns}/{proj}/ → ns/proj
    const match = root.match(/archives[/\\]([^/\\]+)[/\\]([^/\\]+)/);
    if (match) return `${match[1]}/${match[2]}`;

    // 从文件夹名推断
    const dirName = path.basename(root);
    // 检查是否在 archives 子目录
    const parent = path.basename(path.dirname(root));
    if (fs.existsSync(path.join(root, 'cjpm.toml'))) {
        return `${parent}/${dirName}`.replace(/^\.\//, '');
    }
    return dirName;
}

/**
 * 处理 engine 诊断: 选中错误文本 → cjc-run.py engine
 */
async function handleEngineDiagnose(cjcPath) {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showWarningMessage('请先选中错误文本');
        return;
    }

    const selection = editor.document.getText(editor.selection);
    if (!selection) {
        vscode.window.showWarningMessage('请选中错误文本后再试');
        return;
    }

    vscode.window.showInformationMessage(`🔍 诊断: "${selection.slice(0, 80)}..."`);

    try {
        const result = await execCmd(`python3 "${cjcPath}" engine "${selection.replace(/"/g, '\\"')}"`);
        if (result.stderr) {
            showResultPanel('Cangjie 知识图谱诊断', result.stderr);
        } else {
            showResultPanel('Cangjie 知识图谱诊断', result.stdout || '未找到匹配');
        }
    } catch (err) {
        vscode.window.showErrorMessage(`诊断失败: ${err.message}`);
    }
}

/**
 * 处理快速修复: 从知识图谱获取修复建议
 */
async function handleQuickFix(cjcPath) {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;

    const selection = editor.document.getText(editor.selection);
    if (!selection) {
        vscode.window.showWarningMessage('请选中错误文本');
        return;
    }

    const result = await execCmd(`python3 "${cjcPath}" engine "${selection.replace(/"/g, '\\"')}"`);
    const output = result.stdout || result.stderr;

    // 提取解决方案
    const solutionMatch = output.match(/方案:\s*(.+)/);
    if (solutionMatch) {
        const snippet = solutionMatch[1].trim();
        editor.edit((editBuilder) => {
            editBuilder.insert(editor.selection.end, `\n// 💡 知识图谱建议: ${snippet}`);
        });
        vscode.window.showInformationMessage('✅ 已插入修复建议');
    } else {
        vscode.window.showWarningMessage('知识图谱中未找到修复建议');
    }
}

/**
 * 处理预扫描
 */
async function handlePreScan(cjcPath) {
    const projectId = getProjectId();
    if (!projectId) {
        vscode.window.showWarningMessage('无法识别项目 ID');
        return;
    }

    vscode.window.showInformationMessage(`⚡ 预扫描: ${projectId}`);
    showResultPanel('Cangjie 预扫描', `开始预扫描 ${projectId}...\n`);

    try {
        const result = await execCmd(`python3 "${cjcPath}" pre-scan ${projectId}`);
        showResultPanel('Cangjie 预扫描', result.stdout || result.stderr || '扫描完成，无问题');
        vscode.window.showInformationMessage('✅ 预扫描完成');
    } catch (err) {
        vscode.window.showErrorMessage(`预扫描失败: ${err.message}`);
    }
}

/**
 * 运行预扫描 (保存时自动调用)
 */
async function runPreScan(cjcPath, document) {
    const projectId = getProjectId();
    if (!projectId) return;

    try {
        const result = await execCmd(`python3 "${cjcPath}" pre-scan ${projectId}`);
        if (result.stderr && result.stderr.includes('ERROR')) {
            // 在问题上显示诊断
            const diagnostics = parseDiagnostics(result.stderr);
            if (diagnostics.length > 0) {
                const diagnosticCollection = vscode.languages.createDiagnosticCollection('cangjie');
                diagnosticCollection.set(document.uri, diagnostics);
                // 5秒后清除
                setTimeout(() => diagnosticCollection.clear(), 5000);
            }
        }
    } catch (err) {
        // 静默失败，不打断用户
        console.error('pre-scan error:', err.message);
    }
}

/**
 * 处理构建
 */
async function handleBuildProject(cjcPath) {
    const projectId = getProjectId();
    if (!projectId) {
        vscode.window.showWarningMessage('无法识别项目 ID');
        return;
    }

    vscode.window.showInformationMessage(`🏗 构建: ${projectId}`);
    const terminal = vscode.window.createTerminal('Cangjie Build');
    terminal.show();
    terminal.sendText(`python3 "${cjcPath}" build ${projectId}`);
}

/**
 * 显示结果面板
 */
function showResultPanel(title, content) {
    const panel = vscode.window.createOutputChannel(title);
    panel.clear();
    panel.append(content);
    panel.show();
}

/**
 * 执行命令
 */
function execCmd(cmd) {
    return new Promise((resolve, reject) => {
        exec(cmd, { cwd: vscode.workspace.workspaceFolders?.[0]?.uri?.fsPath },
            (error, stdout, stderr) => {
                if (error && !stdout) {
                    reject(error);
                } else {
                    resolve({ stdout, stderr });
                }
            }
        );
    });
}

/**
 * 解析诊断信息 (从 pre-scan 输出)
 */
function parseDiagnostics(text) {
    const diagnostics = [];
    const lines = text.split('\n');
    for (const line of lines) {
        const match = line.match(/(ERROR|WARN):\s*(.+)/);
        if (match) {
            const severity = match[1] === 'ERROR'
                ? vscode.DiagnosticSeverity.Error
                : vscode.DiagnosticSeverity.Warning;
            diagnostics.push(new vscode.Diagnostic(
                new vscode.Range(0, 0, 0, 0),
                match[2].trim(),
                severity
            ));
        }
    }
    return diagnostics;
}

/**
 * 停用扩展
 */
function deactivate() {
    console.log('Cangjie Build Helper 已停用');
}

module.exports = { activate, deactivate };
