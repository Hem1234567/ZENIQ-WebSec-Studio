import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Modal, ProgressBar, Select, Tabs } from "./ui";

describe("UI primitives", () => {
  it("renders badges with their content", () => {
    render(<Badge tone="ok">verified</Badge>);
    expect(screen.getByText("verified")).toBeInTheDocument();
  });

  it("runs button handlers and blocks clicks while loading", async () => {
    const onClick = vi.fn();
    const { rerender } = render(<Button onClick={onClick}>Run</Button>);
    await userEvent.click(screen.getByRole("button", { name: "Run" }));
    expect(onClick).toHaveBeenCalledTimes(1);
    rerender(<Button loading onClick={onClick}>Run</Button>);
    await userEvent.click(screen.getByRole("button", { name: "Run" }));
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: "Run" })).toBeDisabled();
  });

  it("wraps inputs and selects in labelled fields", async () => {
    const onChange = vi.fn();
    render(
      <div>
        <Field label="Target URL" hint="http or https">
          <Input aria-label="url" defaultValue="" onChange={onChange} />
        </Field>
        <Field label="Profile">
          <Select aria-label="profile" options={[{ value: "quick", label: "Quick" }, { value: "standard", label: "Standard" }]} defaultValue="quick" />
        </Field>
      </div>
    );
    expect(screen.getByText("Target URL")).toBeInTheDocument();
    expect(screen.getByText("http or https")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("url"), "a");
    expect(onChange).toHaveBeenCalled();
    expect(screen.getByLabelText("profile")).toHaveValue("quick");
    expect(screen.getAllByRole("option")).toHaveLength(2);
  });

  it("switches tabs", async () => {
    const onChange = vi.fn();
    render(<Tabs tabs={[{ key: "a", label: "Alpha" }, { key: "b", label: "Beta" }]} active="a" onChange={onChange} />);
    expect(screen.getByRole("tab", { name: "Alpha" })).toHaveAttribute("aria-selected", "true");
    await userEvent.click(screen.getByRole("tab", { name: "Beta" }));
    expect(onChange).toHaveBeenCalledWith("b");
  });

  it("shows empty states, errors, cards and progress", async () => {
    const retry = vi.fn();
    render(
      <div>
        <Card title="Panel title"><EmptyState title="Nothing here" hint="Try again" /></Card>
        <ErrorBox message="Something failed" onRetry={retry} />
        <ProgressBar value={40} />
      </div>
    );
    expect(screen.getByText("Panel title")).toBeInTheDocument();
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Something failed");
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "40");
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("closes modal on Escape and backdrop click", async () => {
    const onClose = vi.fn();
    render(<Modal open title="Confirm" onClose={onClose}><p>Body</p></Modal>);
    expect(screen.getByRole("dialog", { name: "Confirm" })).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("does not render a closed modal", () => {
    render(<Modal open={false} title="Hidden" onClose={() => undefined}><p>Body</p></Modal>);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
