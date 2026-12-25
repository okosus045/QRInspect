#!/usr/bin/env python3
"""QRInspect native desktop interface — local only."""
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

import qrinspect as core

BG='#101a25'; PANEL='#1a2836'; TEXT='#eaf2f8'; MUTED='#a0b3c4'; ACCENT='#60d8c6'; BORDER='#354958'; WARN='#f6cb86'
FONT=('Segoe UI',10)


class App:
    def __init__(self,root):
        self.root=root; root.title('QRInspect'); root.geometry('1000x675');root.minsize(800,600);root.configure(bg=BG);root.protocol('WM_DELETE_WINDOW',self.close)
        self.path=tk.StringVar(value='No image selected');self.status=tk.StringVar(value='Choose a QR image to inspect locally.');self.kind=tk.StringVar(value='No payload selected');self.summary=tk.StringVar(value='No code has been decoded.');self.dimensions=tk.StringVar(value='Image dimensions: —');self.warning=tk.StringVar(value='No network requests.');self.revealed=False
        self.events=queue.Queue();self.worker=None;self.cancel=None;self.closing=False;self.results=[];self.index=None
        self.theme();self.layout();root.after(75,self.poll)

    def theme(self):
        s=ttk.Style(self.root);s.theme_use('clam');s.configure('.',font=FONT,background=BG,foreground=TEXT,bordercolor=BORDER)
        s.configure('TFrame',background=BG);s.configure('Panel.TFrame',background=PANEL)
        s.configure('TLabel',background=BG,foreground=TEXT);s.configure('Title.TLabel',font=('Segoe UI',26,'bold'));s.configure('Sub.TLabel',foreground=MUTED,font=('Segoe UI',10));s.configure('Accent.TLabel',foreground=ACCENT,font=('Segoe UI',10,'bold'))
        s.configure('Panel.TLabel',background=PANEL,foreground=TEXT);s.configure('Card.TLabel',background=PANEL,font=('Segoe UI',13,'bold'));s.configure('Hero.TLabel',background=PANEL,font=('Segoe UI',18,'bold'),foreground=ACCENT);s.configure('Muted.TLabel',background=PANEL,foreground=MUTED,font=('Segoe UI',9));s.configure('Warning.TLabel',background=PANEL,foreground=WARN,font=('Segoe UI',10))
        s.configure('TButton',background=BORDER,foreground=TEXT,borderwidth=0,padding=(11,8));s.map('TButton',background=[('active','#486371'),('disabled',PANEL)],foreground=[('disabled',MUTED)])
        s.configure('Primary.TButton',background=ACCENT,foreground=BG,font=('Segoe UI',10,'bold'));s.map('Primary.TButton',background=[('active','#91ecdf'),('disabled',BORDER)],foreground=[('disabled',MUTED)])
        s.configure('Treeview',background=BG,fieldbackground=BG,foreground=TEXT,borderwidth=0,rowheight=29);s.configure('Treeview.Heading',background=BORDER,foreground=TEXT,font=('Segoe UI',9,'bold'),padding=6);s.map('Treeview',background=[('selected','#365f63')],foreground=[('selected',TEXT)])
        s.configure('Horizontal.TProgressbar',troughcolor=BORDER,background=ACCENT,bordercolor=BORDER)

    def layout(self):
        main=ttk.Frame(self.root,padding=(22,18));main.pack(fill='both',expand=True);main.columnconfigure(0,weight=2);main.columnconfigure(1,weight=3);main.rowconfigure(2,weight=1)
        head=ttk.Frame(main);head.grid(row=0,column=0,columnspan=2,sticky='ew');ttk.Label(head,text='QRInspect',style='Title.TLabel').pack(side='left');ttk.Label(head,text='LOCAL QR INSPECTION   /   '+core.VERSION,style='Accent.TLabel').pack(side='right')
        ttk.Label(main,text='Read the code before opening it. No network lookups, no automatic link launches.',style='Sub.TLabel').grid(row=1,column=0,columnspan=2,sticky='w',pady=(4,16))
        left=ttk.Frame(main,style='Panel.TFrame',padding=16);left.grid(row=2,column=0,sticky='nsew',padx=(0,7));left.columnconfigure(0,weight=1);left.rowconfigure(7,weight=1)
        ttk.Label(left,text='01   Choose QR source',style='Card.TLabel').grid(row=0,column=0,sticky='w')
        self.browse_button=ttk.Button(left,text='Select QR image…',style='Primary.TButton',command=self.browse);self.browse_button.grid(row=1,column=0,sticky='ew',pady=(12,5))
        self.text_button=ttk.Button(left,text='Inspect text manually…',command=self.manual);self.text_button.grid(row=2,column=0,sticky='ew')
        ttk.Label(left,textvariable=self.path,style='Muted.TLabel',wraplength=275).grid(row=3,column=0,sticky='w',pady=(10,0));ttk.Label(left,textvariable=self.dimensions,style='Muted.TLabel').grid(row=4,column=0,sticky='w',pady=(3,8))
        self.progress=ttk.Progressbar(left,mode='indeterminate');self.progress.grid(row=5,column=0,sticky='ew',pady=(5,12))
        ttk.Label(left,text='DECODED CODES',style='Muted.TLabel').grid(row=6,column=0,sticky='w')
        self.tree=ttk.Treeview(left,columns=('number','type'),show='headings',selectmode='browse',height=6);self.tree.heading('number',text='CODE');self.tree.heading('type',text='TYPE');self.tree.column('number',width=65,minwidth=60,stretch=False);self.tree.column('type',width=210,minwidth=100);self.tree.grid(row=7,column=0,sticky='nsew',pady=(4,8));self.tree.bind('<<TreeviewSelect>>',self.select)
        self.cancel_button=ttk.Button(left,text='Cancel decoding',state='disabled',command=self.stop);self.cancel_button.grid(row=8,column=0,sticky='ew')
        self.clear_button=ttk.Button(left,text='Clear local results',command=self.clear);self.clear_button.grid(row=9,column=0,sticky='ew',pady=(6,0))
        ttk.Label(left,text='Nothing is uploaded. Known credential, payment and login payloads are hidden by default. Raw values are retained only in this session.',style='Muted.TLabel',wraplength=280).grid(row=10,column=0,sticky='w',pady=(12,0))
        right=ttk.Frame(main,style='Panel.TFrame',padding=16);right.grid(row=2,column=1,sticky='nsew',padx=(7,0));right.columnconfigure(0,weight=1);right.rowconfigure(3,weight=2);right.rowconfigure(6,weight=1)
        ttk.Label(right,text='02   Inspect payload',style='Card.TLabel').grid(row=0,column=0,columnspan=2,sticky='w');ttk.Label(right,textvariable=self.kind,style='Hero.TLabel',wraplength=460).grid(row=1,column=0,columnspan=2,sticky='w',pady=(10,0));ttk.Label(right,textvariable=self.summary,style='Muted.TLabel',wraplength=460).grid(row=2,column=0,columnspan=2,sticky='w',pady=(2,9))
        structure=ttk.Frame(right,style='Panel.TFrame');structure.grid(row=3,column=0,columnspan=2,sticky='nsew');structure.columnconfigure(0,weight=1);structure.rowconfigure(0,weight=1)
        self.analysis=tk.Text(structure,bg=BG,fg=TEXT,relief='flat',wrap='word',padx=11,pady=9,font=FONT,height=8,state='disabled');self.analysis.tag_configure('key',foreground=ACCENT,font=('Segoe UI',10,'bold'));self.analysis.tag_configure('note',foreground=WARN)
        scrollbar=ttk.Scrollbar(structure,orient='vertical',command=self.analysis.yview);self.analysis.configure(yscrollcommand=scrollbar.set);self.analysis.grid(row=0,column=0,sticky='nsew');scrollbar.grid(row=0,column=1,sticky='ns')
        ttk.Label(right,textvariable=self.warning,style='Warning.TLabel',wraplength=460).grid(row=4,column=0,columnspan=2,sticky='w',pady=(8,8))
        ttk.Label(right,text='PAYLOAD  /  LOCAL VIEW',style='Muted.TLabel').grid(row=5,column=0,columnspan=2,sticky='w')
        self.payload=tk.Text(right,bg=BG,fg=TEXT,relief='flat',wrap='word',padx=10,pady=8,font=('Consolas',10),height=4,state='disabled');self.payload.grid(row=6,column=0,columnspan=2,sticky='nsew',pady=(4,8))
        self.reveal_button=ttk.Button(right,text='Reveal value…',command=self.reveal,state='disabled');self.reveal_button.grid(row=7,column=0,sticky='w')
        self.copy_button=ttk.Button(right,text='Copy payload',style='Primary.TButton',command=self.copy,state='disabled');self.copy_button.grid(row=7,column=1,sticky='e')
        ttk.Label(main,textvariable=self.status,style='Accent.TLabel',wraplength=740).grid(row=3,column=0,columnspan=2,sticky='w',pady=(12,0))
        self.set_text(self.analysis,'Structural checks are indicators only. A QR code without warnings is not proven trustworthy.');self.set_text(self.payload,'[No decoded payload]')

    @staticmethod
    def set_text(widget,message):
        widget.configure(state='normal');widget.delete('1.0','end');widget.insert('1.0',message);widget.configure(state='disabled')

    def browse(self):
        if self.worker and self.worker.is_alive():return
        path=filedialog.askopenfilename(parent=self.root,title='Choose a QR image',filetypes=[('Images','*.png *.jpg *.jpeg *.bmp *.webp *.tif *.tiff'),('All files','*')]);
        if not path:return
        self.start_decode(Path(path))

    def start_decode(self,path):
        self.clear();self.path.set(path.name);self.status.set('Decoding locally…');self.cancel=threading.Event();self.progress.start(14)
        for b in (self.browse_button,self.text_button,self.clear_button):b.configure(state='disabled')
        self.cancel_button.configure(state='normal')
        def work():
            try:self.events.put(('done',core.decode_image(path,self.cancel)))
            except core.DecodeCancelled:self.events.put(('cancelled',None))
            except (core.DecodeError,OSError,ValueError) as err:self.events.put(('error',str(err)))
        self.worker=threading.Thread(target=work,daemon=False);self.worker.start()

    def manual(self):
        if self.worker and self.worker.is_alive():return
        # Explicit user paste only; no clipboard read by the application.
        value=simpledialog.askstring('Inspect text','Paste a QR payload here. Contents are masked while typing.',parent=self.root,show='•')
        if value is None:return
        self.clear();self.path.set('Manual text input');self.load([value],[])

    def poll(self):
        try:
            while True:
                kind,data=self.events.get_nowait();self.progress.stop();self.cancel_button.configure(state='disabled')
                if not self.closing:
                    for b in (self.browse_button,self.text_button,self.clear_button):b.configure(state='normal')
                if kind=='done':
                    w,h=data['image_dimensions'];self.dimensions.set(f'Image dimensions: {w} × {h}');self.load(data['payloads'],data['warnings'])
                elif kind=='cancelled':self.status.set('Decoding cancelled. No payload loaded.')
                else:self.status.set('Decoding unavailable or failed.');self.set_text(self.analysis,data);self.warning.set('No network fallback is used.')
        except queue.Empty:pass
        if self.closing and not (self.worker and self.worker.is_alive()):self.root.destroy();return
        self.root.after(75,self.poll)

    def load(self,values,warnings):
        try:self.results=[core.inspect(value) for value in values]
        except ValueError as err:self.status.set(str(err));return
        self.tree.delete(*self.tree.get_children())
        for i,r in enumerate(self.results):self.tree.insert('','end',iid=str(i),values=(f'{i+1:02}',r.kind))
        self.warning.set(' '.join(warnings) if warnings else 'Structural warnings are not a reputation check.')
        if self.results:self.tree.selection_set('0');self.select();self.status.set(f'{len(self.results)} code(s) decoded. No links opened.')
        else:self.status.set('No nonempty text QR decoded.');self.set_text(self.analysis,'No payload found. Try a sharp, larger image. This is not proof the image has no QR code.')

    def select(self,_event=None):
        sel=self.tree.selection()
        if not sel:return
        self.index=int(sel[0]);self.revealed=False;self.render()

    def render(self):
        if self.index is None:return
        r=self.results[self.index];self.kind.set(r.kind);self.summary.set(r.summary)
        self.analysis.configure(state='normal');self.analysis.delete('1.0','end')
        for label,value in r.fields:self.analysis.insert('end',label+'  ',('key',));self.analysis.insert('end',value+'\n')
        for note in r.warnings:self.analysis.insert('end','• '+note+'\n',('note',))
        self.analysis.configure(state='disabled');self.set_text(self.payload,core.printable(r.raw) if self.revealed or not r.hidden else '[Hidden by default — reveal only if you intend to view this value]')
        self.reveal_button.configure(state='normal' if r.hidden else 'disabled',text='Hide value' if self.revealed else 'Reveal value…')
        self.copy_button.configure(state='normal' if r.copy_allowed and (self.revealed or not r.hidden) else 'disabled')

    def reveal(self):
        if self.index is None:return
        if self.revealed:self.revealed=False;self.render();return
        if messagebox.askyesno('Reveal private content?','This payload may contain a password, token, personal information or payment details. Reveal it on this screen? No network request is made.',parent=self.root):self.revealed=True;self.render()

    def copy(self):
        if self.index is None:return
        r=self.results[self.index]
        if not r.copy_allowed or (r.hidden and not self.revealed):return
        if messagebox.askyesno('Copy payload?','Copy this exact value to the system clipboard? Clipboard managers may retain it. Nothing will open automatically.',parent=self.root):
            self.root.clipboard_clear();self.root.clipboard_append(r.raw);self.status.set('Copied explicitly. Nothing was opened.')

    def clear(self):
        if self.worker and self.worker.is_alive():return
        self.results=[];self.index=None;self.revealed=False;self.tree.delete(*self.tree.get_children());self.kind.set('No payload selected');self.summary.set('No code has been decoded.');self.path.set('No image selected');self.dimensions.set('Image dimensions: —');self.warning.set('No network requests.');self.set_text(self.analysis,'Structural inspection only. No code has been processed.');self.set_text(self.payload,'[No decoded payload]');self.reveal_button.configure(state='disabled');self.copy_button.configure(state='disabled');self.status.set('Choose a QR image to inspect locally.')

    def stop(self):
        if self.cancel:self.cancel.set();self.cancel_button.configure(state='disabled');self.status.set('Cancelling decoder…')

    def close(self):
        if self.worker and self.worker.is_alive():self.closing=True;self.stop()
        else:self.root.destroy()


def main():
    root=tk.Tk();App(root);root.mainloop()

if __name__=='__main__':main()
