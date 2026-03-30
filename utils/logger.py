"""WAPT-AI — Logger"""
import logging
import sys

def setup_logger(name: str = "wapt_ai", level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
        logger.addHandler(h)
    logger.setLevel(level)
    return logger

def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"wapt_ai.{name}")
