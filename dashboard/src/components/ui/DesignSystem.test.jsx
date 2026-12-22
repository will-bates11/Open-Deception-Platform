import React, { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import Banner from './Banner';
import Button from './Button';
import Drawer from './Drawer';
import { Field, Input, Switch } from './FormControls';
import Modal from './Modal';
import Tabs from './Tabs';

describe('design system primitives', () => {
  it('connects field guidance and errors to the control', () => {
    render(
      <Field label="Listener port" hint="Choose an unallocated port." error="Port is unavailable." required>
        <Input type="number" />
      </Field>,
    );

    const input = screen.getByRole('spinbutton', { name: 'Listener port' });
    expect(input).toBeRequired();
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Choose an unallocated port. Port is unavailable.');
  });

  it('supports switch and tab keyboard interaction', async () => {
    const user = userEvent.setup();
    function Example() {
      const [enabled, setEnabled] = useState(false);
      const [active, setActive] = useState('one');
      return (
        <>
          <Switch checked={enabled} onChange={(event) => setEnabled(event.target.checked)} label="Stream alerts" />
          <Tabs
            label="Example tabs"
            activeId={active}
            onChange={setActive}
            tabs={[
              { id: 'one', label: 'One', content: 'First panel' },
              { id: 'two', label: 'Two', content: 'Second panel' },
            ]}
          />
        </>
      );
    }
    render(<Example />);

    const toggle = screen.getByRole('switch', { name: 'Stream alerts' });
    await user.click(toggle);
    expect(toggle).toBeChecked();

    const firstTab = screen.getByRole('tab', { name: 'One' });
    firstTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: 'Two' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tabpanel')).toHaveTextContent('Second panel');
  });

  it('announces destructive banners as alerts', () => {
    render(<Banner variant="danger" title="Deployment failed">Retry the request.</Banner>);
    expect(screen.getByRole('alert')).toHaveTextContent('Deployment failed');
  });

  it('closes overlays with Escape and restores trigger focus', async () => {
    const user = userEvent.setup();
    function Example() {
      const [modal, setModal] = useState(false);
      const [drawer, setDrawer] = useState(false);
      return (
        <>
          <Button onClick={() => setModal(true)}>Open modal</Button>
          <Button onClick={() => setDrawer(true)}>Open drawer</Button>
          <Modal isOpen={modal} onClose={() => setModal(false)} title="Confirm"><Button>Confirm</Button></Modal>
          <Drawer isOpen={drawer} onClose={() => setDrawer(false)} title="Details"><Button>Done</Button></Drawer>
        </>
      );
    }
    render(<Example />);

    const modalTrigger = screen.getByRole('button', { name: 'Open modal' });
    await user.click(modalTrigger);
    expect(screen.getByRole('dialog', { name: 'Confirm' })).toBeVisible();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Confirm' })).not.toBeInTheDocument();
    expect(modalTrigger).toHaveFocus();

    const drawerTrigger = screen.getByRole('button', { name: 'Open drawer' });
    await user.click(drawerTrigger);
    expect(screen.getByRole('dialog', { name: 'Details' })).toBeVisible();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Details' })).not.toBeInTheDocument();
    expect(drawerTrigger).toHaveFocus();
  });

  it.each([
    ['dialog', Modal],
    ['drawer', Drawer],
  ])('keeps focus in a %s field while its parent re-renders on each keystroke', async (_name, Overlay) => {
    const user = userEvent.setup();
    function Harness() {
      const [value, setValue] = useState('');
      return (
        <Overlay isOpen onClose={() => {}} title="Edit">
          <Field label="Port"><Input value={value} onChange={(event) => setValue(event.target.value)} /></Field>
        </Overlay>
      );
    }
    render(<Harness />);

    const input = screen.getByLabelText('Port');
    await user.click(input);
    await user.keyboard('10001');

    expect(input).toHaveValue('10001');
    expect(input).toHaveFocus();
  });
});
