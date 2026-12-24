#!/usr/bin/env python3
"""Small chat agent for the local llama-server, with a calculator tool."""
import ast
import json
import operator
import urllib.request

URL = "http://127.0.0.1:8080/v1/chat/completions"
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}


def calc(expr):
    """Safe arithmetic: numbers and + - * / only."""
    def walk(n):
        if isinstance(n, ast.Constant) and type(n.value) in (int, float):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in OPS:
            return OPS[type(n.op)](walk(n.left), walk(n.right))
        raise ValueError("unsupported expression")
    return walk(ast.parse(expr, mode="eval").body)


def ask(history):
    body = json.dumps({"messages": history, "temperature": 0.3, "max_tokens": 512}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)["choices"][0]["message"]["content"].strip()


def main():
    history = [{"role": "system", "content": "You are a helpful assistant. Answer briefly."}]
    print("Type a question, '=2*21' for the calculator, or 'exit'.")
    while True:
        try:
            text = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if text == "exit":
            break
        if not text:
            continue
        try:
            if text.startswith("="):
                print(calc(text[1:]))
                continue
            history.append({"role": "user", "content": text})
            answer = ask(history)
            history.append({"role": "assistant", "content": answer})
            history[1:] = history[1:][-6:]
            print(answer)
        except (OSError, ValueError, SyntaxError, ZeroDivisionError, KeyError) as e:
            print("Error:", e)


if __name__ == "__main__":
    main()
