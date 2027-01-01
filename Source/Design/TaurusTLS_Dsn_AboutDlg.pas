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
  TfrmAboutTaurusTLS = class(TForm)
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
  TfrmAboutTaurusTLS.Show;
end;

{ TfrmAboutTaurusTLS }

constructor TfrmAboutTaurusTLS.Create;
begin
  inherited Create(nil);
  lblHeader.Caption:=gsTaurusTLSProductName;
  lblVersion.Caption:=GetTaurusTLSVersion(RSTaurusTLSVersionPrefix, '');
  lblCopyright.Caption:=RSCopyright;
  lblLicense.Caption:=RSLicense;
  memAcknowledgements.Lines.Text:=GetThirdPartyAcknowlegements(True);
  btnOk.Caption:=RSOk;
end;

class procedure TfrmAboutTaurusTLS.Show;
var
  lInstance: TfrmAboutTaurusTLS;

begin
  lInstance:=TfrmAboutTaurusTLS.Create;
  try
    lInstance.ShowModal;
  finally
    lInstance.Free;
  end;
end;

end.
