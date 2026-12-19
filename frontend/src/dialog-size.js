import "./dialog-size.css";

export function sizeDialog(dialog, heading) {
  dialog.classList.remove("expanded-dialog");
  const control = document.createElement("button");
  control.type = "button";
  control.className = "ghost dialog-size";
  function render() {
    const full = dialog.classList.contains("expanded-dialog");
    control.title = full ? "还原窗口" : "最大化窗口";
    control.setAttribute("aria-label", control.title);
    control.innerHTML = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="' +
      (full ? "M9 3v6H3m18 0h-6V3M3 15h6v6m6 0v-6h6" : "M3 9V3h6m6 0h6v6M3 15v6h6m6 0h6v-6") + '"/></svg>';
  }
  control.onclick = () => {
    dialog.classList.toggle("expanded-dialog");
    render();
  };
  render();
  const tools = document.createElement("div");
  tools.className = "dialog-tools";
  tools.append(control, heading.lastElementChild);
  heading.append(tools);
}
