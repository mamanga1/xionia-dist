// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Test de regresión FIX AUDIT:
// con "to <peer>" activo, un comando de la Jaula sin "/" (ls, cat, cd,
// mkdir, rm, ...) se mandaba LITERAL como mensaje de chat al peer en vez
// de ejecutarse. La causa era una lista de exclusión escrita a mano que
// se desincronizó del switch real de handleCommand.
//
// Este test no repite esa lista a mano por segunda vez — eso es
// exactamente lo que falló la primera vez. En cambio parsea main.go,
// extrae cada etiqueta del switch REAL de handleCommand, y exige que
// isShellCommand() reconozca toda etiqueta sin "/". Si mañana se agrega
// un comando al switch y alguien se olvida de isShellCommand, este test
// falla solo — no hace falta acordarse de actualizar dos lugares.
package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

func TestIsShellCommandCubreElSwitch(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parseando main.go: %v", err)
	}

	var sw *ast.SwitchStmt
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "handleCommand" || fd.Body == nil {
			continue
		}
		for _, stmt := range fd.Body.List {
			if s, ok := stmt.(*ast.SwitchStmt); ok {
				sw = s
				break
			}
		}
	}
	if sw == nil {
		t.Fatal("no encontré el switch de nivel superior en handleCommand — ¿se renombró o reestructuró la función?")
	}

	visto := map[string]bool{}
	for _, clause := range sw.Body.List {
		cc, ok := clause.(*ast.CaseClause)
		if !ok || cc.List == nil { // default:
			continue
		}
		for _, expr := range cc.List {
			lit, ok := expr.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			label, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("etiqueta de case no parseable (%s): %v", lit.Value, err)
			}
			if strings.HasPrefix(label, "/") {
				continue // la forma con barra ya está exenta en handleCommand
			}
			visto[label] = true
			if !isShellCommand(label) {
				t.Errorf("el switch de handleCommand reconoce %q pero isShellCommand(%q) devuelve false — "+
					"con chat activo ese comando se va a mandar como texto literal al peer", label, label)
			}
		}
	}

	// Sanity: que el test efectivamente haya encontrado algo — si el
	// parseo del switch se rompe silenciosamente (0 case labels), el
	// loop de arriba no falla nunca y el test "pasa" sin verificar nada.
	if len(visto) < 10 {
		t.Fatalf("solo encontré %d etiquetas de case sin \"/\" en el switch — esperaba varias decenas; "+
			"¿el parseo de main.go encontró el switch correcto?", len(visto))
	}
}

// Casos puntuales del bug original — regresión directa, sin pasar por
// el parser, para que quede explícito cuál fue el síntoma.
func TestIsShellCommandComandosDeJaulaYAlias(t *testing.T) {
	deberianSerComando := []string{
		"ls", "cat", "cd", "pwd", "mkdir", "rm", "rmdir", "mv", "cp",
		"touch", "head", "tail", "grep", "edit", "import", "export",
		"sign", "verify", "pdf", "send", "cls", "q", "?",
	}
	for _, cmd := range deberianSerComando {
		if !isShellCommand(cmd) {
			t.Errorf("isShellCommand(%q) = false — se va a mandar como chat con \"to\" activo", cmd)
		}
	}

	// Texto de chat normal: NO debe reconocerse como comando, si no
	// cualquier mensaje que empiece con una de estas palabras se comería
	// la primera palabra como comando en vez de mandarse como chat.
	noDeberianSerComando := []string{
		"hola", "como andas", "catalina vino ayer", "lsss", "",
	}
	for _, cmd := range noDeberianSerComando {
		if isShellCommand(cmd) {
			t.Errorf("isShellCommand(%q) = true — un mensaje de chat normal se interpretaría como comando", cmd)
		}
	}
}
