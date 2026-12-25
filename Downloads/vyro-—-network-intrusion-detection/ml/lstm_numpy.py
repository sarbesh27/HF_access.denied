"""Pure NumPy stacked LSTM classifier for VYRO (no TensorFlow, no Keras).

Architecture:
  Input(window_size, n_features)
    -> LSTM(hidden_1, return_sequences=True)
    -> Dropout(dropout_1)
    -> LSTM(hidden_2, return_sequences=False)
    -> Dropout(dropout_2)
    -> Dense(n_classes) -> Softmax

Trained with exact Backpropagation Through Time (BPTT), class-weighted
cross-entropy loss, global gradient norm clipping, and Adam optimization.
Weights are persisted cleanly to a single .npz archive (vyro_lstm_model.npz).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np


def _sigmoid(x: np.ndarray) -> np.ndarray:
    x_clip = np.clip(x, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-x_clip))


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exp_vals = np.exp(shifted)
    return exp_vals / np.sum(exp_vals, axis=1, keepdims=True)


def _xavier_init(rng: np.random.Generator, fan_in: int, fan_out: int) -> np.ndarray:
    limit = np.sqrt(6.0 / (fan_in + fan_out))
    return rng.uniform(-limit, limit, size=(fan_in, fan_out)).astype(np.float32)


def _lstm_forward(
    X: np.ndarray,
    Wx: np.ndarray,
    Wh: np.ndarray,
    b: np.ndarray,
    return_sequences: bool,
) -> tuple[np.ndarray, list[tuple[np.ndarray, ...]]]:
    """Run forward pass of a standard LSTM layer over batch (N, T, F)."""
    n_batch, seq_len, _ = X.shape
    hidden_size = Wh.shape[0]
    h_t = np.zeros((n_batch, hidden_size), dtype=np.float32)
    c_t = np.zeros((n_batch, hidden_size), dtype=np.float32)
    h_outputs = []
    cache = []

    for t in range(seq_len):
        x_t = X[:, t, :]
        h_prev = h_t
        c_prev = c_t

        gates = x_t @ Wx + h_prev @ Wh + b
        i_t = _sigmoid(gates[:, :hidden_size])
        f_t = _sigmoid(gates[:, hidden_size : 2 * hidden_size])
        g_t = np.tanh(gates[:, 2 * hidden_size : 3 * hidden_size])
        o_t = _sigmoid(gates[:, 3 * hidden_size :])

        c_t = f_t * c_prev + i_t * g_t
        h_t = o_t * np.tanh(c_t)

        if return_sequences:
            h_outputs.append(h_t)
        cache.append((x_t, h_prev, c_prev, i_t, f_t, g_t, o_t, c_t))

    if return_sequences:
        return np.stack(h_outputs, axis=1), cache
    return h_t, cache


def _lstm_backward(
    dh_seq: np.ndarray,
    Wx: np.ndarray,
    Wh: np.ndarray,
    cache: list[tuple[np.ndarray, ...]],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Run exact BPTT backward pass through one LSTM layer."""
    n_batch, seq_len, hidden_size = dh_seq.shape
    in_size = Wx.shape[0]

    dWx = np.zeros_like(Wx, dtype=np.float32)
    dWh = np.zeros_like(Wh, dtype=np.float32)
    db = np.zeros((4 * hidden_size,), dtype=np.float32)
    dX = np.zeros((n_batch, seq_len, in_size), dtype=np.float32)

    dh_next = np.zeros((n_batch, hidden_size), dtype=np.float32)
    dc_next = np.zeros((n_batch, hidden_size), dtype=np.float32)

    for t in range(seq_len - 1, -1, -1):
        x_t, h_prev, c_prev, i_t, f_t, g_t, o_t, c_t = cache[t]
        dh = dh_seq[:, t, :] + dh_next
        tanh_c = np.tanh(c_t)

        do = dh * tanh_c
        dc = dh * o_t * (1.0 - tanh_c * tanh_c) + dc_next
        df = dc * c_prev
        di = dc * g_t
        dg = dc * i_t
        dc_next = dc * f_t

        di_pre = di * i_t * (1.0 - i_t)
        df_pre = df * f_t * (1.0 - f_t)
        dg_pre = dg * (1.0 - g_t * g_t)
        do_pre = do * o_t * (1.0 - o_t)

        dgates = np.concatenate([di_pre, df_pre, dg_pre, do_pre], axis=1)
        dWx += x_t.T @ dgates
        dWh += h_prev.T @ dgates
        db += np.sum(dgates, axis=0)
        dX[:, t, :] = dgates @ Wx.T
        dh_next = dgates @ Wh.T

    return dX, dWx, dWh, db


class VyroNumpyLSTM:
    """Two-layer stacked LSTM sequence classifier implemented purely in NumPy."""

    PARAM_NAMES = (
        "W1x", "W1h", "b1",
        "W2x", "W2h", "b2",
        "Wd", "bd",
    )

    def __init__(
        self,
        window_size: int,
        n_features: int,
        n_classes: int,
        hidden_1: int = 64,
        hidden_2: int = 32,
        dropout_1: float = 0.25,
        dropout_2: float = 0.2,
        seed: int = 42,
    ) -> None:
        self.window_size = int(window_size)
        self.n_features = int(n_features)
        self.n_classes = int(n_classes)
        self.hidden_1 = int(hidden_1)
        self.hidden_2 = int(hidden_2)
        self.dropout_1 = float(dropout_1)
        self.dropout_2 = float(dropout_2)

        rng = np.random.default_rng(seed)

        b1 = np.zeros((4 * hidden_1,), dtype=np.float32)
        b1[hidden_1 : 2 * hidden_1] = 1.0  # Forget gate bias initialization

        b2 = np.zeros((4 * hidden_2,), dtype=np.float32)
        b2[hidden_2 : 2 * hidden_2] = 1.0

        self.params: dict[str, np.ndarray] = {
            "W1x": _xavier_init(rng, n_features, 4 * hidden_1),
            "W1h": _xavier_init(rng, hidden_1, 4 * hidden_1),
            "b1": b1,
            "W2x": _xavier_init(rng, hidden_1, 4 * hidden_2),
            "W2h": _xavier_init(rng, hidden_2, 4 * hidden_2),
            "b2": b2,
            "Wd": _xavier_init(rng, hidden_2, n_classes),
            "bd": np.zeros((n_classes,), dtype=np.float32),
        }

    def _forward(
        self,
        X: np.ndarray,
        training: bool = False,
        rng: np.random.Generator | None = None,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        h1_seq, cache1 = _lstm_forward(
            X, self.params["W1x"], self.params["W1h"], self.params["b1"], return_sequences=True
        )
        if training and self.dropout_1 > 0.0 and rng is not None:
            keep1 = 1.0 - self.dropout_1
            mask1 = (rng.random(h1_seq.shape, dtype=np.float32) < keep1).astype(np.float32) / keep1
            h1_in = h1_seq * mask1
        else:
            mask1 = None
            h1_in = h1_seq

        h2_last, cache2 = _lstm_forward(
            h1_in, self.params["W2x"], self.params["W2h"], self.params["b2"], return_sequences=False
        )
        if training and self.dropout_2 > 0.0 and rng is not None:
            keep2 = 1.0 - self.dropout_2
            mask2 = (rng.random(h2_last.shape, dtype=np.float32) < keep2).astype(np.float32) / keep2
            h2_in = h2_last * mask2
        else:
            mask2 = None
            h2_in = h2_last

        logits = h2_in @ self.params["Wd"] + self.params["bd"]
        probs = _softmax(logits)
        return probs, {
            "cache1": cache1,
            "cache2": cache2,
            "mask1": mask1,
            "mask2": mask2,
            "h2_in": h2_in,
        }

    def predict(self, X: np.ndarray, batch_size: int = 512, verbose: int = 0) -> np.ndarray:
        """Predict class probabilities for sequence tensor X of shape (N, T, F)."""
        del verbose
        X_arr = np.asarray(X, dtype=np.float32)
        if len(X_arr) == 0:
            return np.zeros((0, self.n_classes), dtype=np.float32)
        outputs = []
        for start in range(0, len(X_arr), max(1, batch_size)):
            chunk = X_arr[start : start + batch_size]
            probs, _ = self._forward(chunk, training=False)
            outputs.append(probs)
        return np.vstack(outputs)

    def _compute_metrics(
        self,
        X: np.ndarray,
        y: np.ndarray,
        batch_size: int,
        sample_weights: np.ndarray | None = None,
    ) -> tuple[float, float]:
        probs = self.predict(X, batch_size=batch_size)
        n = len(y)
        idx = np.arange(n)
        neg_log = -np.log(np.clip(probs[idx, y], 1e-12, 1.0))
        if sample_weights is not None:
            loss = float(np.sum(neg_log * sample_weights) / max(float(np.sum(sample_weights)), 1e-12))
        else:
            loss = float(np.mean(neg_log))
        acc = float(np.mean(np.argmax(probs, axis=1) == y))
        return loss, acc

    def fit(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        epochs: int = 20,
        batch_size: int = 256,
        learning_rate: float = 3e-3,
        class_weight: dict[int, float] | None = None,
        patience: int = 4,
        seed: int = 42,
    ) -> dict[str, list[float]]:
        """Train the stacked LSTM with Adam, gradient clipping, and early stopping."""
        rng = np.random.default_rng(seed)
        X_tr = np.asarray(X_train, dtype=np.float32)
        y_tr = np.asarray(y_train, dtype=np.int64)
        X_va = np.asarray(X_val, dtype=np.float32)
        y_va = np.asarray(y_val, dtype=np.int64)

        w_tr = np.ones(len(y_tr), dtype=np.float32)
        if class_weight:
            for cls_idx, weight in class_weight.items():
                w_tr[y_tr == int(cls_idx)] = float(weight)

        m = {k: np.zeros_like(v) for k, v in self.params.items()}
        v = {k: np.zeros_like(v) for k, v in self.params.items()}
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        step = 0
        lr = float(learning_rate)

        history: dict[str, list[float]] = {
            "loss": [],
            "val_loss": [],
            "accuracy": [],
            "val_accuracy": [],
        }

        best_val_loss = float("inf")
        best_params = {k: arr.copy() for k, arr in self.params.items()}
        stale_epochs = 0

        for epoch in range(1, epochs + 1):
            perm = rng.permutation(len(X_tr))
            batch_losses = []
            batch_correct = 0

            for start in range(0, len(X_tr), batch_size):
                b_idx = perm[start : start + batch_size]
                xb = X_tr[b_idx]
                yb = y_tr[b_idx]
                wb = w_tr[b_idx]
                w_sum = max(float(np.sum(wb)), 1e-12)

                probs, cache = self._forward(xb, training=True, rng=rng)
                row_idx = np.arange(len(yb))
                batch_loss = float(
                    -np.sum(wb * np.log(np.clip(probs[row_idx, yb], 1e-12, 1.0))) / w_sum
                )
                batch_losses.append(batch_loss)
                batch_correct += int(np.sum(np.argmax(probs, axis=1) == yb))

                dlogits = probs.copy()
                dlogits[row_idx, yb] -= 1.0
                dlogits *= (wb[:, None] / w_sum).astype(np.float32)

                dWd = cache["h2_in"].T @ dlogits
                dbd = np.sum(dlogits, axis=0)
                dh2 = dlogits @ self.params["Wd"].T
                if cache["mask2"] is not None:
                    dh2 *= cache["mask2"]

                dh2_seq = np.zeros((len(yb), self.window_size, self.hidden_2), dtype=np.float32)
                dh2_seq[:, -1, :] = dh2
                dh1_in, dW2x, dW2h, db2 = _lstm_backward(
                    dh2_seq, self.params["W2x"], self.params["W2h"], cache["cache2"]
                )
                if cache["mask1"] is not None:
                    dh1_in *= cache["mask1"]

                _, dW1x, dW1h, db1 = _lstm_backward(
                    dh1_in, self.params["W1x"], self.params["W1h"], cache["cache1"]
                )

                grads = {
                    "W1x": dW1x, "W1h": dW1h, "b1": db1,
                    "W2x": dW2x, "W2h": dW2h, "b2": db2,
                    "Wd": dWd, "bd": dbd,
                }

                # Global L2 gradient clipping for LSTM stability
                total_norm = float(np.sqrt(sum(float(np.sum(g * g)) for g in grads.values())))
                if total_norm > 5.0:
                    scale = np.float32(5.0 / (total_norm + 1e-8))
                    grads = {k: g * scale for k, g in grads.items()}

                step += 1
                b1_corr = 1.0 - beta1**step
                b2_corr = 1.0 - beta2**step
                for name in self.PARAM_NAMES:
                    g = grads[name]
                    m[name] = beta1 * m[name] + (1.0 - beta1) * g
                    v[name] = beta2 * v[name] + (1.0 - beta2) * (g * g)
                    m_hat = m[name] / b1_corr
                    v_hat = v[name] / b2_corr
                    self.params[name] -= np.float32(lr) * m_hat / (np.sqrt(v_hat) + eps)

            tr_loss = float(np.mean(batch_losses)) if batch_losses else 0.0
            tr_acc = float(batch_correct / max(1, len(X_tr)))
            va_loss, va_acc = self._compute_metrics(X_va, y_va, batch_size=batch_size * 2)

            history["loss"].append(tr_loss)
            history["accuracy"].append(tr_acc)
            history["val_loss"].append(va_loss)
            history["val_accuracy"].append(va_acc)

            print(
                f"Epoch {epoch:02d}/{epochs:02d} — "
                f"loss: {tr_loss:.4f} - acc: {tr_acc:.4f} - "
                f"val_loss: {va_loss:.4f} - val_acc: {va_acc:.4f}"
            )

            if va_loss < best_val_loss - 1e-4:
                best_val_loss = va_loss
                best_params = {k: arr.copy() for k, arr in self.params.items()}
                stale_epochs = 0
            else:
                stale_epochs += 1
                if stale_epochs == 2:
                    lr *= 0.5
                if stale_epochs >= patience:
                    print(f"[train] Early stopping at epoch {epoch} (best val_loss={best_val_loss:.4f})")
                    break

        self.params = best_params
        return history

    def save(self, path: Path) -> None:
        """Persist LSTM architecture metadata and weights as a compressed .npz file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        meta = np.array(
            [
                self.window_size,
                self.n_features,
                self.n_classes,
                self.hidden_1,
                self.hidden_2,
            ],
            dtype=np.int32,
        )
        np.savez_compressed(
            str(path),
            arch=meta,
            dropout=np.array([self.dropout_1, self.dropout_2], dtype=np.float32),
            **self.params,
        )

    @classmethod
    def load(cls, path: Path) -> "VyroNumpyLSTM":
        """Load a saved pure-NumPy LSTM model from a .npz archive."""
        with np.load(str(path), allow_pickle=False) as data:
            arch = data["arch"]
            dropout = data["dropout"]
            instance = cls(
                window_size=int(arch[0]),
                n_features=int(arch[1]),
                n_classes=int(arch[2]),
                hidden_1=int(arch[3]),
                hidden_2=int(arch[4]),
                dropout_1=float(dropout[0]),
                dropout_2=float(dropout[1]),
            )
            instance.params = {name: np.asarray(data[name], dtype=np.float32) for name in cls.PARAM_NAMES}
        return instance
