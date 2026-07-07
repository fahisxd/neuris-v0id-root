# neuris-v0id-root

> **Decode → Extract Features → Neural Verdict**

Neuris is an AI-powered input firewall built completely from scratch in Python.

The goal is simple:

Given any user supplied input, determine whether it is:

- SAFE
- XSS
- SQL Injection
- Path Traversal
- Command Injection

Unlike most ML security demos, Neuris does **not** rely on TensorFlow, PyTorch, Scikit-Learn or any neural network framework.

Every neuron, weight update, backpropagation step and training loop was implemented manually.

---

# Why I Built This

It didn't start because I wanted to build an AI.

It started because I kept asking myself:

> **"What actually is AI?"**

Is it...

- magic?
- a brain?
- some mysterious formula?
- something only huge companies understand?

Reading articles and watching videos wasn't enough.

So I decided to build one myself.

Instead of using an existing framework, I implemented a neural network from scratch to understand what actually happens during training and prediction.

By the end of this project I realized something surprisingly simple:

> AI isn't magic.
>
> It's millions (or billions) of mathematical operations whose weights have been learned from data.

Neuris exists because of curiosity.

---

# Features

- Manual neural network implementation
- Manual forward propagation
- Manual backpropagation
- Manual gradient descent
- Feature-engineered payload analysis
- Input preprocessing pipeline
- Payload classification
- Interactive terminal scanner
- Accuracy evaluation
- Confusion matrix generation
- Explainable feature signals

---

# Detection Categories

Neuris currently classifies:

- SAFE
- Cross Site Scripting (XSS)
- SQL Injection
- Path Traversal
- Command Injection

---

# Pipeline

```
Raw Input
      │
      ▼
Input Processing
      │
      ▼
Feature Extraction
      │
      ▼
Neural Network
      │
      ▼
Prediction
```

---

# Input Processing

Before feature extraction every payload is normalized.

Current preprocessing:

- URL decode (recursive)
- HTML entity decode
- Unicode NFKC normalization
- Lowercasing
- Null byte removal
- Zero-width character removal
- Whitespace normalization

Example:

```
Original

&#60;script&#62;alert(1)&#60;/script&#62;

↓

Processed

<script>alert(1)</script>
```

---

# Feature Extraction

Neuris currently extracts eleven features from every input.

## Security Features

- HTML markers
- JavaScript indicators
- HTML event handlers
- SQL Injection indicators
- Path Traversal indicators
- Command Injection indicators

## Statistical Features

- Base64 density
- Mixed case ratio
- Case switching ratio
- Symbol density
- Shannon entropy

These values become the neural network input.

---

# Neural Network

Architecture:

```
11 Input Neurons
        │
        ▼
16 Hidden Neurons
        │
        ▼
5 Output Neurons
```

Output classes:

```
SAFE
XSS
SQLI
PATH_TRAVERSAL
COMMAND_INJECTION
```

Everything was implemented manually.

No machine learning frameworks are used.

---

# Training

The network is trained using:

- Forward propagation
- Backpropagation
- Sigmoid activation
- Gradient descent
- One-hot encoded labels

Weights are saved as JSON after training.

---

# Dataset

The training dataset is **synthetic/generated** specifically for defensive classification.

It contains examples for:

- SAFE
- XSS
- SQL Injection
- Path Traversal
- Command Injection

The dataset is intended for learning defensive detection patterns, **not exploitation**.

### Pattern References

Payload styles and attack patterns were inspired by publicly available defensive references.

#### XSS

OWASP explains Cross Site Scripting (XSS) as injected browser-executable code reflected, stored or processed by web applications.

The OWASP Testing Guide also documents reflected XSS through crafted HTTP parameters.

#### SQL Injection

OWASP's SQL Injection Prevention Cheat Sheet defines SQL injection and defensive context.

PortSwigger's SQL Injection Cheat Sheet documents common SQL syntax patterns across multiple database engines.

#### Path Traversal

OWASP's Path Traversal documentation covers classic traversal along with encoded and double-encoded variants such as:

```
../
%2e%2e%2f
%252e%252e%255c
```

#### Command Injection

OWASP defines command injection as attempts to execute operating system commands through vulnerable applications.

Its testing guide also explains defensive testing approaches.

### Summary

Dataset:

> Synthetic / Generated

Pattern References:

- OWASP
- PortSwigger

---

# Accuracy

Current evaluation:

```
99%+
```

Example metrics:

```
SAFE
XSS
SQLI
PATH_TRAVERSAL
COMMAND_INJECTION
```

(See evaluation results for detailed confusion matrices.)

---

# CLI

Neuris includes an interactive terminal interface.

Features:

- Live scanning
- Prediction confidence
- Neural output scores
- Feature signals
- Scan history
- Payload preprocessing view

Example:

```
Prediction

COMMAND_INJECTION

Confidence

94%

Signals

Command Injection Indicators: 2
Entropy: 3.91
Base64 Density: 0.74
```

---

# Future Roadmap

- Better obfuscated payload detection
- Runtime/API execution detection
- Additional preprocessing
- More feature engineering
- Larger datasets
- HTTP API
- Model versioning
- Better confidence calibration
- Detection explanations
- More attack categories

---

# Built With

Python

Everything else was implemented manually.

No:

- TensorFlow
- PyTorch
- Scikit-Learn
- Keras

---

# Credits

## Terminal UI

The CLI interface was built with assistance from **OpenAI Codex**.

## CLI Design Inspiration

The terminal layout and overall interface style were inspired by **Claude Code**.

---

# License

MIT License

---

# Final Thoughts

This project wasn't built to compete with enterprise security products.

It was built to answer one question:

> **"What actually is AI?"**

The best way I know to understand something is to build it.

Neuris is the result of that curiosity.
