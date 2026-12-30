"""Draws docs/examples/story.gif from a real run of demo.py. Only needed to renew the picture.

    python -m pip install pillow
    python docs/make_animation.py
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import demo  # noqa: E402

SIZE, SCALE = (960, 520), 2
BACK, CARD, EDGE = "#12141f", "#1f2337", "#39405f"
WHITE, GREY, DIM = "#f3f4fa", "#a9b0cc", "#59607f"
GREEN, RED, BLUE = "#2fbf71", "#f0564a", "#6ea0ff"
STATES = ("QUEUED", "CLAIMED", "RUNNING", "VERIFYING", "COMPLETED")
CARDS = ("TASK", "THE COMPUTER SAYS", "THE FILE REALLY CONTAINS", "THE BROKER DECIDES")


class Frame:
    def __init__(self):
        self.image = Image.new("RGB", (SIZE[0]*SCALE, SIZE[1]*SCALE), BACK)
        self.pen = ImageDraw.Draw(self.image)

    def text(self, x, y, value, size=20, color=WHITE, anchor="la", bold=False):
        self.pen.text((x*SCALE, y*SCALE), value, fill=color, font=ImageFont.load_default(size*SCALE), anchor=anchor,
                      stroke_width=1 if bold else 0, stroke_fill=color)

    def box(self, x, y, w, h, fill=CARD, edge=EDGE, width=1):
        self.pen.rounded_rectangle([x*SCALE, y*SCALE, (x+w)*SCALE, (y+h)*SCALE], 10*SCALE, fill, edge, width*SCALE)

    def done(self):
        return self.image.resize(SIZE, Image.Resampling.LANCZOS)


def story(number, title, result, shown):
    """One frame of a story with its first `shown` cards filled in."""
    frame = Frame()
    frame.text(40, 26, f"{number}  {title}", 27, bold=True)
    good = result["refused"] is None
    contents = (
        (f'Write "{demo.WANTED}"', demo.FILE, WHITE),
        ("OK" if result["answer"]["ok"] else "failed", f"exit code {result['answer']['exit_code']}", GREEN),
        (f'"{result["found"]}"', "read by a separate check", GREEN if good else RED),
        ("COMPLETED" if good else "NOT COMPLETED",
         "the file is free for the next task" if good else "the file stays reserved for review",
         GREEN if good else RED))
    for i, (name, (value, note, color)) in enumerate(zip(CARDS, contents)):
        x, y = 40 + (i % 2)*450, 84 + (i // 2)*160
        visible, newest = i < shown, i == shown - 1
        frame.box(x, y, 430, 140, CARD if visible else BACK, color if newest and i else EDGE, 3 if newest else 1)
        frame.text(x+22, y+18, f"{i+1}  {name}", 15, GREY if visible else DIM)
        if visible:
            frame.text(x+22, y+48, value, 31, color, bold=True)
            frame.text(x+22, y+100, note, 17, GREY)
    reached = {0: 0, 1: 1, 2: 3, 3: 4, 4: len(result["states"])}[shown]
    for i, state in enumerate(STATES):
        x = 40 + i*177
        on = i < reached
        final = state == "COMPLETED"
        frame.box(x, 418, 172, 38, (GREEN if final else BLUE) if on else BACK, EDGE)
        frame.text(x+86, 437, state, 15, BACK if on else DIM, "mm", bold=on)
    frame.text(40, 480, "Computer, file and check are simulated. The journal and the reservation are the published broker code.", 14, GREY)
    return frame.done()


def ending(good, bad):
    frame = Frame()
    frame.text(480, 60, "Same answer. Different proof.", 36, anchor="mm", bold=True)
    for x, result, color in ((40, good, GREEN), (490, bad, RED)):
        frame.box(x, 120, 430, 250, CARD, color, 3)
        frame.text(x+24, 142, "The computer says", 17, GREY)
        frame.text(x+24, 166, "OK", 28, GREEN, bold=True)
        frame.text(x+24, 214, "The file really contains", 17, GREY)
        frame.text(x+24, 238, f'"{result["found"]}"', 28, color, bold=True)
        frame.text(x+24, 290, "The broker decides", 17, GREY)
        frame.text(x+24, 314, "COMPLETED" if result["refused"] is None else "NOT COMPLETED", 28, color, bold=True)
    frame.text(480, 420, 'An answer of "OK" is not proof. Sandra checks the result itself.', 23, anchor="mm")
    frame.text(40, 480, "Computer, file and check are simulated. The journal and the reservation are the published broker code.", 14, GREY)
    return frame.done()


def main():
    good, bad = demo.run(demo.WANTED), demo.run(demo.CUT_SHORT)
    shown = [(ending(good, bad), 3500)]
    for number, title, result in ((1, "The computer says OK, and the file is right", good),
                                  (2, "The computer says OK, but the file was cut short", bad)):
        for cards, wait in ((1, 1500), (2, 1700), (3, 2200), (4, 3000)):
            shown.append((story(number, title, result, cards), wait))
    # One set of colours for the whole animation, so that nothing flickers between frames.
    sheet = Image.new("RGB", (SIZE[0], SIZE[1]*3))
    for i, at in enumerate((0, 4, 8)):
        sheet.paste(shown[at][0], (0, SIZE[1]*i))
    palette = sheet.quantize(128)
    pictures = [picture.quantize(palette=palette, dither=Image.Dither.NONE) for picture, _ in shown]
    target = ROOT/"docs"/"examples"/"story.gif"
    pictures[0].save(target, save_all=True, append_images=pictures[1:], duration=[wait for _, wait in shown],
                     loop=0, optimize=False)
    print(target, target.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
