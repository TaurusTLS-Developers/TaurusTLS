{******************************************************************************}
{*  TaurusTLS                                                                 *}
{*           https://github.com/JPeterMugaas/TaurusTLS                        *}
{*                                                                            *}
{*  Copyright (c) 2024 TaurusTLS Developers, All Rights Reserved              *}
{*                                                                            *}
{* Portions of this software are Copyright (c) 1993 – 2018,                   *}
{* Chad Z. Hower (Kudzu) and the Indy Pit Crew – http://www.IndyProject.org/  *}
{******************************************************************************}
{$I TaurusTLSCompilerDefines.inc}

unit TaurusTLS_Dsn_AboutDlg;

interface

uses
  {$IFDEF FPC}
  Classes,
  Graphics, Controls, Forms, StdCtrls, ExtCtrls
  {$ELSE}
  System.Classes,
  Vcl.Graphics, Vcl.Controls, Vcl.Forms, Vcl.StdCtrls, Vcl.ExtCtrls,
  Vcl.Imaging.pngimage
  {$ENDIF}
  ;

type
  TfrmAbout = class(TForm)
    pnlHeader: TPanel;
    imgLogo: TImage;
    pnlHeaderText: TPanel;
    lblVersion: TLabel;
    lblHeader: TLabel;
    lblCopyright: TLabel;
    pnlBottom: TPanel;
    memAcknowledgements: TMemo;
    btnOk: TButton;
    lblLicense: TLabel;
  private
    { Private declarations }
  public
    { Public declarations }
    class procedure Show; overload;
    constructor Create; reintroduce;
  end;

procedure AboutDlg;

implementation

{$IFDEF FPC}
  {$R *.lfm}
{$ELSE}
  {$R *.dfm}
{$ENDIF}

uses
  {$IFDEF FPC}
  SysUtils,
  {$ELSE}
  System.SysUtils, Winapi.Windows,
  {$ENDIF}
  TaurusTLS_Dsn_Const,
  TaurusTLS_Dsn_ResourceStrings;

procedure AboutDlg;
begin
  TfrmAbout.Show;
end;

{ TfrmAbout }

constructor TfrmAbout.Create;
begin
  inherited Create(nil);
  lblHeader.Caption:=gsTaurusTLSProductName;
  lblVersion.Caption:=GetTaurusTLSVersion(RSTaurusTLSVersionPrefix, '');
  lblCopyright.Caption:=RSCopyright;
  lblLicense.Caption:=RSLicense;
  memAcknowledgements.Lines.Text:=GetThirdPartyAcknowlegements(True);
  btnOk.Caption:=RSOk;
end;

class procedure TfrmAbout.Show;
var
  lInstance: TfrmAbout;

begin
  lInstance:=TfrmAbout.Create;
  try
    lInstance.ShowModal;
  finally
    lInstance.Free;
  end;
end;

end.
