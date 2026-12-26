/**
 * Minimal offline TypeScript declarations for the VS Code Extension API
 * so integrations/vscode compiles cleanly without @types/vscode.
 */
declare module "vscode" {
  export interface Disposable {
    dispose(): unknown;
  }

  export type Event<T> = (
    listener: (e: T) => unknown,
    thisArgs?: unknown,
    disposables?: Disposable[]
  ) => Disposable;

  export class EventEmitter<T> implements Disposable {
    readonly event: Event<T>;
    fire(data: T): void;
    dispose(): void;
  }

  export class Uri {
    static file(path: string): Uri;
    static parse(value: string): Uri;
    readonly scheme: string;
    readonly path: string;
    readonly fsPath: string;
    toString(): string;
  }

  export class Position {
    readonly line: number;
    readonly character: number;
    constructor(line: number, character: number);
  }

  export class Range {
    readonly start: Position;
    readonly end: Position;
    constructor(start: Position, end: Position);
    constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number);
  }

  export enum DiagnosticSeverity {
    Error = 0,
    Warning = 1,
    Information = 2,
    Hint = 3,
  }

  export class Diagnostic {
    range: Range;
    message: string;
    severity: DiagnosticSeverity;
    source?: string;
    code?: string | number;
    constructor(range: Range, message: string, severity?: DiagnosticSeverity);
  }

  export interface DiagnosticCollection extends Disposable {
    readonly name: string;
    set(uri: Uri, diagnostics: readonly Diagnostic[] | undefined): void;
    delete(uri: Uri): void;
    clear(): void;
    dispose(): void;
  }

  export enum TreeItemCollapsibleState {
    None = 0,
    Collapsed = 1,
    Expanded = 2,
  }

  export class ThemeIcon {
    readonly id: string;
    constructor(id: string);
  }

  export interface Command {
    title: string;
    command: string;
    tooltip?: string;
    arguments?: unknown[];
  }

  export class TreeItem {
    label?: string;
    id?: string;
    iconPath?: ThemeIcon | Uri | string;
    description?: string | boolean;
    tooltip?: string;
    command?: Command;
    collapsibleState?: TreeItemCollapsibleState;
    contextValue?: string;
    constructor(label: string, collapsibleState?: TreeItemCollapsibleState);
  }

  export interface TreeDataProvider<T> {
    onDidChangeTreeData?: Event<T | undefined | null | void>;
    getTreeItem(element: T): TreeItem | Thenable<TreeItem>;
    getChildren(element?: T): T[] | Thenable<T[]>;
  }

  export interface TreeView<T> extends Disposable {
    readonly visible: boolean;
    message?: string;
    title?: string;
    description?: string;
  }

  export interface OutputChannel extends Disposable {
    readonly name: string;
    append(value: string): void;
    appendLine(value: string): void;
    clear(): void;
    show(preserveFocus?: boolean): void;
  }

  export interface WorkspaceFolder {
    readonly uri: Uri;
    readonly name: string;
    readonly index: number;
  }

  export interface WorkspaceConfiguration {
    get<T>(section: string): T | undefined;
    get<T>(section: string, defaultValue: T): T;
  }

  export interface ExtensionContext {
    readonly subscriptions: { push(...items: Disposable[]): number };
  }

  export namespace workspace {
    export const workspaceFolders: readonly WorkspaceFolder[] | undefined;
    export function getConfiguration(section?: string): WorkspaceConfiguration;
  }

  export namespace window {
    export function createOutputChannel(name: string): OutputChannel;
    export function createTreeView<T>(
      viewId: string,
      options: { treeDataProvider: TreeDataProvider<T>; showCollapseAll?: boolean }
    ): TreeView<T>;
    export function showInformationMessage(message: string, ...items: string[]): Promise<string | undefined>;
    export function showWarningMessage(message: string, ...items: string[]): Promise<string | undefined>;
    export function showErrorMessage(message: string, ...items: string[]): Promise<string | undefined>;
  }

  export namespace commands {
    export function registerCommand(
      command: string,
      callback: (...args: unknown[]) => unknown
    ): Disposable;
  }

  export namespace languages {
    export function createDiagnosticCollection(name?: string): DiagnosticCollection;
  }
}
