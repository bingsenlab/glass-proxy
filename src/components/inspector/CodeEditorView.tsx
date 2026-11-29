import { css } from "@codemirror/lang-css";
import { html } from "@codemirror/lang-html";
import { javascript } from "@codemirror/lang-javascript";
import { json } from "@codemirror/lang-json";
import { xml } from "@codemirror/lang-xml";
import { defaultHighlightStyle, foldGutter, syntaxHighlighting } from "@codemirror/language";
import { Annotation, Compartment, EditorState, type Extension } from "@codemirror/state";
import { oneDarkHighlightStyle } from "@codemirror/theme-one-dark";
import { EditorView, lineNumbers } from "@codemirror/view";
import { useEffect, useRef } from "react";
import { type ResolvedTheme, usePreferencesStore } from "@/store/usePreferencesStore";

const externalSyncAnnotation = Annotation.define<boolean>();

export type CodeLanguage = "json" | "xml" | "html" | "javascript" | "css" | "plain";

interface CodeEditorViewProps {
  value: string;
  language: CodeLanguage;
  wrapLines?: boolean;
  readOnly?: boolean;
  onChange?: (next: string) => void;
}

const glassBaseTheme = EditorView.theme({
  "&": {
    height: "100%",
    fontSize: "var(--gp-code-size, 12px)",
    backgroundColor: "transparent",
    color: "var(--gp-fg)",
    fontFamily: 'var(--font-mono), "IBM Plex Mono", "SF Mono", Menlo, Consolas, monospace',
  },
  ".cm-scroller": {
    overflow: "auto",
    fontFamily: "inherit",
  },
  ".cm-gutters": {
    backgroundColor: "var(--gp-surface)",
    borderRight: "1px solid var(--gp-border-subtle)",
    color: "var(--gp-fg-muted)",
  },
  ".cm-activeLineGutter": {
    backgroundColor: "transparent",
    color: "var(--gp-fg)",
  },
  ".cm-activeLine": {
    backgroundColor: "color-mix(in oklab, var(--gp-accent) 5%, transparent)",
  },
  ".cm-content": {
    padding: "10px 0",
    caretColor: "var(--gp-accent)",
  },
  ".cm-cursor": {
    borderLeftColor: "var(--gp-accent)",
  },
  "&.cm-focused": {
    outline: "none",
  },
});

const glassLightTheme = [
  syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
  EditorView.theme(
    {
      "&": {
        backgroundColor: "transparent",
        color: "#1b1c19",
      },
      ".cm-selectionBackground, ::selection": {
        backgroundColor: "rgba(29, 30, 27, 0.14) !important",
      },
      ".cm-cursor": {
        borderLeftColor: "#1d1e1b",
      },
    },
    { dark: false },
  ),
];

const glassDarkTheme = [
  syntaxHighlighting(oneDarkHighlightStyle, { fallback: true }),
  EditorView.theme(
    {
      "&": {
        backgroundColor: "transparent",
        color: "#ecebe5",
      },
      ".cm-gutters": {
        backgroundColor: "var(--gp-surface)",
        borderRight: "1px solid var(--gp-border-subtle)",
        color: "var(--gp-fg-muted)",
      },
      ".cm-activeLineGutter": {
        backgroundColor: "transparent",
        color: "var(--gp-fg)",
      },
      ".cm-foldPlaceholder": {
        backgroundColor: "var(--gp-surface-subtle)",
        border: "1px solid var(--gp-border)",
        color: "var(--gp-fg-muted)",
      },
      ".cm-selectionBackground, ::selection": {
        backgroundColor: "rgba(233, 232, 225, 0.18) !important",
      },
      ".cm-cursor": {
        borderLeftColor: "#e9e8e1",
      },
    },
    { dark: true },
  ),
];

function themeExtension(theme: ResolvedTheme): Extension {
  return theme === "dark" ? glassDarkTheme : glassLightTheme;
}

function languageExtension(lang: CodeLanguage): Extension {
  switch (lang) {
    case "json":
      return json();
    case "xml":
      return xml();
    case "html":
      return html();
    case "javascript":
      return javascript();
    case "css":
      return css();
    default:
      return [];
  }
}

function lineSeparatorExtension(text: string): Extension {
  return text.includes("\r\n") ? EditorState.lineSeparator.of("\r\n") : [];
}

export function CodeEditorView({
  value,
  language,
  wrapLines = true,
  readOnly = true,
  onChange,
}: CodeEditorViewProps) {
  const resolvedTheme = usePreferencesStore((s) => s.resolvedTheme);
  const containerRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const lastExternalValueRef = useRef<string>(value);

  const langComp = useRef(new Compartment());
  const wrapComp = useRef(new Compartment());
  const editableComp = useRef(new Compartment());
  const lineSepComp = useRef(new Compartment());
  const themeComp = useRef(new Compartment());

  useEffect(() => {
    if (!containerRef.current) return;
    lastExternalValueRef.current = value;
    const state = EditorState.create({
      doc: value,
      extensions: [
        lineSepComp.current.of(lineSeparatorExtension(value)),
        editableComp.current.of([
          EditorState.readOnly.of(readOnly),
          EditorView.editable.of(!readOnly),
        ]),
        EditorView.updateListener.of((update) => {
          if (!update.docChanged || !onChangeRef.current) return;
          if (update.transactions.every((tr) => tr.annotation(externalSyncAnnotation))) {
            return;
          }
          const next = update.state.sliceDoc();
          lastExternalValueRef.current = next;
          onChangeRef.current(next);
        }),
        lineNumbers(),
        foldGutter(),
        themeComp.current.of(themeExtension(resolvedTheme)),
        glassBaseTheme,
        langComp.current.of(languageExtension(language)),
        wrapComp.current.of(wrapLines ? EditorView.lineWrapping : []),
      ],
    });
    const view = new EditorView({
      state,
      parent: containerRef.current,
    });
    viewRef.current = view;
    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Initialize once; dynamic updates are dispatched via compartments & transactions below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: [
        langComp.current.reconfigure(languageExtension(language)),
        wrapComp.current.reconfigure(wrapLines ? EditorView.lineWrapping : []),
        editableComp.current.reconfigure([
          EditorState.readOnly.of(readOnly),
          EditorView.editable.of(!readOnly),
        ]),
        themeComp.current.reconfigure(themeExtension(resolvedTheme)),
      ],
    });
  }, [language, wrapLines, readOnly, resolvedTheme]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (value === lastExternalValueRef.current) return;
    lastExternalValueRef.current = value;
    const wantSep = value.includes("\r\n") ? "\r\n" : "\n";
    if (view.state.lineBreak !== wantSep) {
      view.dispatch({
        effects: lineSepComp.current.reconfigure(lineSeparatorExtension(value)),
        annotations: externalSyncAnnotation.of(true),
      });
    }
    const currentDoc = view.state.sliceDoc();
    if (currentDoc !== value) {
      view.dispatch({
        changes: { from: 0, to: view.state.doc.length, insert: value },
        annotations: externalSyncAnnotation.of(true),
      });
    }
  }, [value]);

  return <div ref={containerRef} className="h-full w-full overflow-hidden" />;
}
