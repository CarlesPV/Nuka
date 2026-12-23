"""
Generador de graficos y diagramas de alta resolucion (300 DPI) alineados
con la paleta corporativa-tecnologica de la skill docx-generator.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Sequence, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
from matplotlib.ticker import FuncFormatter
import numpy as np


PALETTE = {
    "primary_dark": "#1B365D",
    "primary_mid": "#2B5B84",
    "accent_teal": "#0E7490",
    "accent_cyan": "#0891B2",
    "slate_mid": "#475569",
    "slate_light": "#94A3B8",
    "grid": "#E2E8F0",
    "bg_soft": "#F8FAFC",
    "text_dark": "#1F2937",
    "text_muted": "#4B5563",
    "amber": "#B45309",
    "green_teal": "#0F766E",
}

SERIES_COLORS = [
    PALETTE["primary_dark"],
    PALETTE["accent_teal"],
    PALETTE["primary_mid"],
    PALETTE["accent_cyan"],
    PALETTE["slate_mid"],
]


def configure_style() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["Calibri", "DejaVu Sans", "Arial"],
        "axes.edgecolor": "#CBD5E1",
        "axes.linewidth": 0.8,
        "axes.labelcolor": PALETTE["text_dark"],
        "axes.titlecolor": PALETTE["primary_dark"],
        "xtick.color": PALETTE["text_muted"],
        "ytick.color": PALETTE["text_muted"],
        "text.color": PALETTE["text_dark"],
        "figure.facecolor": "#FFFFFF",
        "axes.facecolor": "#FFFFFF",
        "savefig.facecolor": "#FFFFFF",
        "savefig.dpi": 300,
    })


def _clean_text(s: str) -> str:
    return s.replace("\u2014", "-").replace("\u2013", "-")


def _format_es_number(value: float, suffix: str = "", decimals: int = 1) -> str:
    """Formatea numeros en convencion espanola (miles con '.', decimales con ',')."""
    val = float(value)
    rounded = round(val, decimals)
    if rounded == 0:
        rounded = 0.0
    if rounded.is_integer():
        num_str = f"{int(rounded):,}".replace(",", ".")
    else:
        num_str = (
            f"{rounded:,.{decimals}f}"
            .replace(",", "\x00")
            .replace(".", ",")
            .replace("\x00", ".")
        )
    return f"{num_str}{suffix}"


def _format_es_tick(value: float, _pos: int) -> str:
    """Formatea marcas de eje en convencion espanola sin perder precision decimal."""
    val = float(value)
    if abs(val) < 1e-9:
        return "0"
    if abs(val - round(val)) < 1e-9:
        return f"{int(round(val)):,}".replace(",", ".")
    raw = f"{val:,.2f}".rstrip("0").rstrip(".")
    return raw.replace(",", "\x00").replace(".", ",").replace("\x00", ".")


def create_grouped_bar_chart(
    categories: Sequence[str],
    series: Dict[str, Sequence[float]],
    title: str,
    ylabel: str,
    output_path: str,
    value_suffix: str = "",
    figsize: Tuple[float, float] = (8.2, 4.2),
) -> str:
    """Crea un grafico de barras agrupadas limpio con etiquetas directas."""
    configure_style()
    fig, ax = plt.subplots(figsize=figsize)

    x = np.arange(len(categories))
    n_series = len(series)
    bar_width = min(0.72 / max(n_series, 1), 0.34)

    for idx, (label, values) in enumerate(series.items()):
        offset = (idx - (n_series - 1) / 2.0) * (bar_width + 0.02)
        color = SERIES_COLORS[idx % len(SERIES_COLORS)]
        bars = ax.bar(
            x + offset,
            values,
            width=bar_width,
            label=_clean_text(label),
            color=color,
            edgecolor="none",
            zorder=3,
        )
        for bar in bars:
            h = bar.get_height()
            lbl = _format_es_number(h, value_suffix)
            offset_y = 4 if h >= 0 else -12
            va = "bottom" if h >= 0 else "top"
            ax.annotate(
                lbl,
                xy=(bar.get_x() + bar.get_width() / 2.0, h),
                xytext=(0, offset_y),
                textcoords="offset points",
                ha="center",
                va=va,
                fontsize=8.2,
                fontweight="bold",
                color=PALETTE["text_dark"],
            )

    ax.set_title(_clean_text(title), fontsize=11.5, fontweight="bold", pad=14, loc="left")
    ax.set_ylabel(_clean_text(ylabel), fontsize=9.5, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels([_clean_text(c) for c in categories], fontsize=9.0)
    ax.yaxis.set_major_formatter(FuncFormatter(_format_es_tick))
    ax.yaxis.grid(True, linestyle="--", linewidth=0.6, color=PALETTE["grid"], zorder=0)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    all_vals = [float(v) for seq in series.values() for v in seq]
    max_val = max(all_vals) if all_vals else 1.0
    min_val = min(all_vals) if all_vals else 0.0
    upper = max_val * 1.18 if max_val > 0 else 1.0
    lower = min_val * 1.18 if min_val < 0 else 0.0
    ax.set_ylim(lower, upper)

    ax.legend(
        frameon=False,
        loc="upper right",
        ncol=min(n_series, 3),
        fontsize=8.8,
    )

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return os.path.abspath(output_path)


def create_line_trend_chart(
    x_labels: Sequence[str],
    series: Dict[str, Sequence[float]],
    title: str,
    ylabel: str,
    output_path: str,
    value_suffix: str = "",
    figsize: Tuple[float, float] = (8.2, 4.0),
) -> str:
    """Crea un grafico de evolucion temporal limpio con marcadores y valores."""
    configure_style()
    fig, ax = plt.subplots(figsize=figsize)

    all_vals = [float(v) for seq in series.values() for v in seq]
    if all_vals:
        ymin, ymax = min(all_vals), max(all_vals)
    else:
        ymin, ymax = 0.0, 1.0
    span = max(ymax - ymin, 1.0)
    y_low = max(0.0, ymin - span * 0.12) if ymin >= 0 else ymin - span * 0.14
    y_high = ymax + span * 0.24

    x = np.arange(len(x_labels))
    for idx, (label, values) in enumerate(series.items()):
        color = SERIES_COLORS[idx % len(SERIES_COLORS)]
        ax.plot(
            x,
            values,
            marker="o",
            linewidth=2.3,
            markersize=6.0,
            color=color,
            label=_clean_text(label),
            zorder=4,
        )
        for xi, yi in zip(x, values):
            # Colocar siempre por encima del punto salvo cuando este muy cerca del techo
            offset_y = 8 if float(yi) < (y_high - span * 0.14) else -13
            lbl = _format_es_number(yi, value_suffix)
            ax.annotate(
                lbl,
                xy=(xi, yi),
                xytext=(0, offset_y),
                textcoords="offset points",
                ha="center",
                fontsize=8.2,
                fontweight="bold",
                color=color,
            )

    ax.set_title(_clean_text(title), fontsize=11.5, fontweight="bold", pad=14, loc="left")
    ax.set_ylabel(_clean_text(ylabel), fontsize=9.5, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels([_clean_text(c) for c in x_labels], fontsize=9.0)
    ax.yaxis.set_major_formatter(FuncFormatter(_format_es_tick))
    ax.yaxis.grid(True, linestyle="--", linewidth=0.6, color=PALETTE["grid"], zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    ax.set_ylim(y_low, y_high)
    ax.legend(frameon=False, loc="upper right", fontsize=8.8)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return os.path.abspath(output_path)


def create_architecture_flow_diagram(
    title: str,
    layers: Sequence[Dict],
    connections: Sequence[Tuple[str, str, str]],
    output_path: str,
    figsize: Tuple[float, float] = (9.6, 5.2),
) -> str:
    """
    Genera un diagrama limpio de arquitectura por capas horizontales.

    layers: lista de diccionarios:
      {
        "name": "Capa de Entrada",
        "bg": "#F0F6FC",
        "border": "#2B5B84",
        "nodes": [
          {"id": "waf", "title": "WAF / Edge", "subtitle": "TLS 1.3 + DDoS", "color": "#1B365D"},
          ...
        ]
      }
    connections: lista de tuplas (id_origen, id_destino, etiqueta_opcional)
    """
    configure_style()
    fig, ax = plt.subplots(figsize=figsize)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")

    # Titulo superior
    ax.text(
        1.5, 96.5, _clean_text(title),
        fontsize=12.0, fontweight="bold", color=PALETTE["primary_dark"],
        ha="left", va="center",
    )
    ax.plot([1.5, 98.5], [93.2, 93.2], color=PALETTE["accent_teal"], linewidth=1.4)

    n_layers = len(layers)
    top_y = 89.0
    bottom_y = 3.0
    gap_y = 4.6
    layer_h = (top_y - bottom_y - gap_y * (n_layers - 1)) / max(n_layers, 1)

    # Mapa de coordenadas y capa de cada nodo: id -> (cx, cy, w, h, layer_idx)
    node_coords: Dict[str, Tuple[float, float, float, float, int]] = {}

    for l_idx, layer in enumerate(layers):
        y_top = top_y - l_idx * (layer_h + gap_y)
        y_bot = y_top - layer_h

        # Contenedor de capa (dejando canal libre a la izquierda para flechas que salten capas)
        bg_box = FancyBboxPatch(
            (4.5, y_bot), 94.0, layer_h,
            boxstyle="round,pad=0.3,rounding_size=1.2",
            facecolor=layer.get("bg", "#F8FAFC"),
            edgecolor=layer.get("border", "#CBD5E1"),
            linewidth=1.0,
            zorder=1,
        )
        ax.add_patch(bg_box)

        # Etiqueta superior izquierda de la capa
        ax.text(
            6.2, y_top - 1.5, _clean_text(layer["name"]).upper(),
            fontsize=7.6, fontweight="bold",
            color=layer.get("border", PALETTE["primary_mid"]),
            ha="left", va="top", zorder=3,
        )

        nodes = layer.get("nodes", [])
        n_nodes = len(nodes)
        if n_nodes == 0:
            continue

        avail_w = 88.0
        gap_x = 3.4
        node_w = min((avail_w - gap_x * (n_nodes - 1)) / n_nodes, 26.5)
        total_nodes_w = n_nodes * node_w + (n_nodes - 1) * gap_x
        start_x = 51.5 - total_nodes_w / 2.0
        node_h = max(layer_h - 6.2, 7.5)
        node_y = y_bot + 1.5

        for n_idx, node in enumerate(nodes):
            nx = start_x + n_idx * (node_w + gap_x)
            col = node.get("color", PALETTE["primary_dark"])

            box = FancyBboxPatch(
                (nx, node_y), node_w, node_h,
                boxstyle="round,pad=0.2,rounding_size=1.0",
                facecolor="#FFFFFF",
                edgecolor=col,
                linewidth=1.5,
                zorder=3,
            )
            ax.add_patch(box)

            # Barra superior de color del nodo
            bar_h = min(2.0, node_h * 0.21)
            top_bar = FancyBboxPatch(
                (nx, node_y + node_h - bar_h), node_w, bar_h,
                boxstyle="round,pad=0.05,rounding_size=0.5",
                facecolor=col,
                edgecolor="none",
                zorder=4,
            )
            ax.add_patch(top_bar)

            cx = nx + node_w / 2.0
            cy = node_y + (node_h - bar_h) / 2.0

            ax.text(
                cx, cy + 1.4, _clean_text(node["title"]),
                fontsize=8.5, fontweight="bold", color=PALETTE["primary_dark"],
                ha="center", va="center", zorder=5,
            )
            if node.get("subtitle"):
                ax.text(
                    cx, cy - 1.9, _clean_text(node["subtitle"]),
                    fontsize=7.2, color=PALETTE["text_muted"],
                    ha="center", va="center", zorder=5,
                )

            node_coords[node["id"]] = (cx, node_y + node_h / 2.0, node_w, node_h, l_idx)

    # Dibujar flechas limpias entre nodos (con canal lateral para saltos multi-capa sin cruzar cajas)
    skip_lane_idx = 0
    for src_id, dst_id, lbl in connections:
        if src_id not in node_coords or dst_id not in node_coords:
            continue
        sx, sy, sw, sh, sl = node_coords[src_id]
        dx, dy, dw, dh, dl = node_coords[dst_id]

        if sl == dl:
            # Conexion horizontal en la misma capa
            if dx > sx:
                p1 = (sx + sw / 2.0 + 0.3, sy)
                p2 = (dx - dw / 2.0 - 0.3, dy)
            else:
                p1 = (sx - sw / 2.0 - 0.3, sy)
                p2 = (dx + dw / 2.0 + 0.3, dy)
            arrow = FancyArrowPatch(
                p1, p2,
                arrowstyle="-|>,head_length=5,head_width=3.2",
                color=PALETTE["slate_mid"],
                linewidth=1.15,
                zorder=6,
            )
            ax.add_patch(arrow)
            if lbl:
                ax.text(
                    (p1[0] + p2[0]) / 2.0, sy + 2.6, _clean_text(lbl),
                    fontsize=6.7, color=PALETTE["primary_mid"], fontweight="bold",
                    ha="center", va="center", zorder=7,
                    bbox=dict(boxstyle="round,pad=0.16", facecolor="#FFFFFF", edgecolor="none", alpha=0.92),
                )
        elif abs(dl - sl) > 1:
            # Enrutamiento ortogonal por el canal izquierdo para no atravesar cajas intermedias
            lane_x = 2.1 + skip_lane_idx * 1.1
            skip_lane_idx += 1
            x_start = sx - sw / 2.0 - 0.3
            x_end = dx - dw / 2.0 - 0.3
            ax.plot([x_start, lane_x, lane_x], [sy, sy, dy],
                    color=PALETTE["accent_teal"], linewidth=1.2, linestyle="--", zorder=6)
            arrow = FancyArrowPatch(
                (lane_x, dy), (x_end, dy),
                arrowstyle="-|>,head_length=5,head_width=3.2",
                color=PALETTE["accent_teal"],
                linewidth=1.2,
                zorder=6,
            )
            ax.add_patch(arrow)
            if lbl:
                ax.text(
                    lane_x, (sy + dy) / 2.0, _clean_text(lbl),
                    fontsize=6.6, color=PALETTE["accent_teal"], fontweight="bold",
                    ha="center", va="center", rotation=90, zorder=7,
                    bbox=dict(boxstyle="round,pad=0.18", facecolor="#FFFFFF", edgecolor="none", alpha=0.95),
                )
        else:
            # Conexion vertical entre capas adyacentes (etiqueta situada exactamente en el hueco entre capas)
            p1 = (sx, sy - sh / 2.0 - 0.3)
            p2 = (dx, dy + dh / 2.0 + 0.3)
            arrow = FancyArrowPatch(
                p1, p2,
                arrowstyle="-|>,head_length=5,head_width=3.2",
                color=PALETTE["slate_mid"],
                linewidth=1.15,
                zorder=6,
            )
            ax.add_patch(arrow)
            if lbl:
                # Situar etiqueta en el espacio limpio entre las dos capas (sin tapar titulos de capa)
                y_layer_gap = top_y - (sl + 1) * layer_h - sl * gap_y - gap_y * 0.5
                t_ratio = (y_layer_gap - p1[1]) / (p2[1] - p1[1]) if abs(p2[1] - p1[1]) > 1e-3 else 0.5
                mx = p1[0] + (p2[0] - p1[0]) * max(0.15, min(0.85, t_ratio))
                ax.text(
                    mx, y_layer_gap, _clean_text(lbl),
                    fontsize=6.7, color=PALETTE["primary_mid"], fontweight="bold",
                    ha="center", va="center", zorder=7,
                    bbox=dict(boxstyle="round,pad=0.18", facecolor="#FFFFFF", edgecolor="#E2E8F0", linewidth=0.5, alpha=0.96),
                )

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    fig.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return os.path.abspath(output_path)
