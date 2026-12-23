// biome-ignore-all lint/suspicious/noArrayIndexKey: a sheet never changes while it is shown.
import type { ReactNode } from "react";
import { Command } from "./parts";
import { type Block, type Inline, inline } from "./sheet";

export function Markdown({ blocks }: { blocks: Block[] }) {
  return blocks.map((block, index) => <One key={index} block={block} />);
}

function One({ block }: { block: Block }): ReactNode {
  switch (block.is) {
    case "heading": {
      const Heading = block.level === 1 ? "h1" : block.level === 2 ? "h2" : "h3";
      return (
        <Heading>
          <Words text={block.text} />
        </Heading>
      );
    }
    case "text":
      return (
        <p>
          <Words text={block.text} />
        </p>
      );
    case "code":
      return <Command>{block.text}</Command>;
    case "list": {
      const List = block.ordered ? "ol" : "ul";
      return (
        <List>
          {block.items.map((item, index) => (
            <li key={index}>
              <Markdown blocks={item} />
            </li>
          ))}
        </List>
      );
    }
    case "table":
      return (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {block.head.map((cell, index) => (
                  <th key={index} scope="col">
                    <Words text={cell} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, index) => (
                <tr key={index}>
                  {row.map((cell, place) => (
                    <td key={place}>
                      <Words text={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
  }
}

export const Words = ({ text }: { text: string }) => <Pieces of={inline(text)} />;

function Pieces({ of }: { of: Inline[] }) {
  return of.map((piece, index) => <Piece key={index} piece={piece} />);
}

function Piece({ piece }: { piece: Inline }): ReactNode {
  switch (piece.is) {
    case "plain":
      return piece.text;
    case "code":
      return <code>{piece.text}</code>;
    case "strong":
      return (
        <strong>
          <Pieces of={piece.inside} />
        </strong>
      );
    case "em":
      return (
        <em>
          <Pieces of={piece.inside} />
        </em>
      );
    case "link":
      // Nothing here opens a page: the window has no network. The address can be copied.
      return (
        <>
          <Pieces of={piece.inside} /> <span className="address">{piece.to}</span>
        </>
      );
  }
}
