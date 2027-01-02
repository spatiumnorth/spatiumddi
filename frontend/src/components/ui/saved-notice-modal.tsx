import { Modal } from "./modal";

/**
 * Shown after a save that went through but changed something else as well:
 * what an address / DHCP reservation save did to the other of the two (#6120).
 */
export function SavedNoticeModal({
  title,
  notes,
  onClose,
}: {
  title: string;
  notes: string[];
  onClose: () => void;
}) {
  return (
    <Modal title={title} onClose={onClose}>
      <div role="status" className="space-y-2 text-sm">
        {notes.map((note, i) => (
          <p key={i} className="break-words">
            {note}
          </p>
        ))}
      </div>
      <div className="mt-4 flex justify-end">
        <button
          type="button"
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
          onClick={onClose}
        >
          OK
        </button>
      </div>
    </Modal>
  );
}
