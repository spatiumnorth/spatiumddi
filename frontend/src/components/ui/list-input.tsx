import { useState, type InputHTMLAttributes } from "react";

type Props = Omit<
  InputHTMLAttributes<HTMLInputElement>,
  "value" | "onChange"
> & {
  value: readonly string[];
  onChange: (list: string[]) => void;
  /** What ends an entry. */
  separator?: string | RegExp;
  /** How a list that did not come from this box is written into it. */
  joinWith?: string;
};

/**
 * A box for a list, typed with separators (#6586). It keeps the text as typed:
 * drawing the parsed list joined again swallowed the separator before the next
 * entry could be typed.
 */
export function ListInput({
  value,
  onChange,
  separator = ",",
  joinWith = ", ",
  onBlur,
  ...props
}: Props) {
  const parse = (text: string) =>
    text
      .split(separator)
      .map((s) => s.trim())
      .filter(Boolean);
  const [text, setText] = useState(() => value.join(joinWith));
  // The value was changed from outside (a reset, a read): show that instead.
  const same = JSON.stringify(parse(text)) === JSON.stringify(value);
  if (!same) setText(value.join(joinWith));
  return (
    <input
      type="text"
      {...props}
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        onChange(parse(e.target.value));
      }}
      onBlur={(e) => {
        setText(value.join(joinWith));
        onBlur?.(e);
      }}
    />
  );
}
