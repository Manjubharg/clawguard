# ClawGuard 🛡️

> ClawHub Skill Security Scanner — 20-Vulnerability Analysis

ClawGuard scans ClawHub skill `.zip` files for security vulnerabilities using AI-powered analysis.

---

## Installation
```bash
git clone 
cd clawguard
pip install -e .
```

## Requirements

- Python 3.10+
- An API key for your chosen model provider

Set your API key as an environment variable:
```bash
# Windows
set ANTHROPIC_API_KEY=your-key-here

# Mac/Linux
export ANTHROPIC_API_KEY=your-key-here
```

---

## Usage
```bash
# Full scan
clawguard scan skill.zip

# Save report to file
clawguard scan skill.zip --output report.txt

# Use a different model provider
clawguard scan skill.zip --provider openai

# Build context only (no scan)
clawguard context skill.zip

# List supported providers
clawguard list-providers
```

---

## Options

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--output` | `-o` | None | Save report to file |
| `--provider` | `-p` | `anthropic` | Model provider |
| `--model` | `-m` | None | Override default model ID |
| `--context-file` | `-c` | `context.txt` | Context file path |
| `--workdir` | `-w` | `.clawguard_tmp` | Temp extraction directory |
| `--keep-tmp` | | False | Keep temp dir after scan |

---

## Supported Providers

| Provider | Install |
|----------|---------|
| Anthropic | *(default, no extra install)* |
| OpenAI / Azure / LiteLLM | `pip install strands-agents[litellm]` |
| Google Gemini | `pip install strands-agents[gemini]` |
| Ollama (local) | `pip install strands-agents[ollama]` |
| Llama API | `pip install strands-agents[llamaapi]` |
| All providers | `pip install strands-agents[all]` |

---

## Project Structure
```
clawguard/
├── pyproject.toml
└── src/
    └── clawguard/
        ├── __init__.py
        ├── main.py           # CLI entrypoint
        ├── extractor.py      # Zip extraction & context building
        └── scanner_agent.py  # AI scanner agent
```

---

## License

MIT